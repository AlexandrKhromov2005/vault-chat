package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import java.io.*
import java.nio.file.Files
import java.nio.file.StandardCopyOption.*
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

// One authenticated record prevents partial advancement of accepted/pending.
// Only Add publication currently has a pending representation.
internal class TrustStore(
    private val root: File,
    server: String,
    account: String,
    subject: String,
    private val cipher: SessionCipher,
    private val checkSession: () -> Unit = {},
) : DeviceTrustStore {
    private val scope = deviceIdentityStorageId(
        DeviceIdentityCrypto.requireCanonicalServer(server),
        DeviceIdentityCrypto.requireCanonicalUuid(account),
    ) + "-" + DeviceIdentityCrypto.requireCanonicalUuid(subject)
    private val aad = "vault-device-trust-v1:$scope".encodeToByteArray()
    internal val file = File(root, DeviceIdentityCrypto.sha256Hex(aad))

    override suspend fun load() = locked { read() }

    override suspend fun compareAndWrite(expected: DeviceTrustSnapshot, replacement: DeviceTrustSnapshot) = locked {
        if (read() != expected) throw DeviceTrustConflictException()
        val plaintext = encode(replacement)
        val bytes = try {
            cipher.encrypt(plaintext, aad)
        } finally {
            plaintext.fill(0)
        }
        require(bytes.size <= MAX_RECORD)
        val temp = File.createTempFile("trust-", ".tmp", root)
        try {
            FileOutputStream(temp).use {
                it.write(bytes)
                it.fd.sync()
            }
            checkSession()
            Files.move(temp.toPath(), file.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
        } finally {
            temp.delete()
        }
        replacement
    }

    private suspend fun <T> locked(action: () -> T): T = withContext(Dispatchers.IO) {
        locks[Math.floorMod(scope.hashCode(), locks.size)].withLock {
            try {
                Files.createDirectories(root.toPath())
                RandomAccessFile(File(root, file.name + ".lock"), "rw").use { handle ->
                    val lock = handle.channel.tryLock() ?: throw DeviceTrustStorageException("trust store busy")
                    lock.use {
                        ensureActive()
                        checkSession()
                        action()
                    }
                }
            } catch (e: Exception) {
                when (e) {
                    is CancellationException, is DeviceTrustException, is DeviceIdentityException -> throw e
                    else -> throw DeviceTrustStorageException("trust store unavailable", e)
                }
            }
        }
    }

    private fun read(): DeviceTrustSnapshot {
        if (Files.notExists(file.toPath())) return DeviceTrustSnapshot(null, null)
        val encrypted = DataInputStream(FileInputStream(file)).use {
            val size = file.length()
            require(size in 1..MAX_RECORD.toLong())
            ByteArray(size.toInt()).also { bytes ->
                it.readFully(bytes)
                require(it.read() == -1)
            }
        }
        val bytes = cipher.decrypt(encrypted, aad)
        try {
            return decode(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    private fun encode(snapshot: DeviceTrustSnapshot): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            val accepted = requireNotNull(snapshot.accepted)
            out.writeLong(accepted.version.toLong())
            out.field(accepted.stateJson, DEVICE_TRUST_MAX_JSON_BYTES)
            val pending = snapshot.pending
            out.writeBoolean(pending != null)
            if (pending != null) {
                require(pending.operation == DeviceTrustOperation.ADD && pending.baseVersion == accepted.version)
                require(pending.version > accepted.version && pending.version == accepted.version + 1uL)
                out.field(pending.stateJson, DEVICE_TRUST_MAX_JSON_BYTES)
                out.field(pending.listWire, MAX_HEX)
                out.field(requireNotNull(pending.linkWire), MAX_HEX)
            }
        }
        return bytes.toByteArray()
    }

    private fun DataOutputStream.field(value: String, limit: Int) {
        require(value.length in 1..limit)
        val bytes = value.encodeToByteArray(throwOnInvalidSequence = true)
        require(bytes.size <= limit)
        writeInt(bytes.size)
        write(bytes)
    }

    private fun DataInputStream.field(limit: Int): String {
        val length = readInt()
        require(length in 1..minOf(limit, available()))
        return ByteArray(length).also(::readFully).decodeToString(throwOnInvalidSequence = true)
    }

    private fun decode(bytes: ByteArray) = DataInputStream(bytes.inputStream()).use { input ->
        val version = input.readLong().toULong()
        require(version > 0uL)
        val accepted = DeviceTrustAccepted(input.field(DEVICE_TRUST_MAX_JSON_BYTES), version)
        val pending = when (input.read()) {
            0 -> null
            1 -> {
                require(version < Long.MAX_VALUE.toULong())
                DeviceTrustPending(DeviceTrustOperation.ADD, version, version + 1uL,
                    input.field(DEVICE_TRUST_MAX_JSON_BYTES), input.field(MAX_HEX), input.field(MAX_HEX))
            }
            else -> throw IOException("invalid trust record")
        }
        require(input.read() == -1)
        DeviceTrustSnapshot(accepted, pending)
    }

    companion object {
        private val locks = Array(64) { Mutex() }
        private const val MAX_HEX = 2 * DEVICE_TRUST_MAX_WIRE_BYTES
        private const val MAX_RECORD = 2 * DEVICE_TRUST_MAX_JSON_BYTES + 2 * MAX_HEX + 128
    }
}
