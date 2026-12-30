package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import io.github.alexandrkhromov2005.vaultchat.core.session.UnreadableSessionException
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.channels.FileChannel
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

internal const val KEY_PACKAGE_WRAPPING_KEY_BYTES: Int = 32

internal enum class WrappingKeyDomain(
    internal val aadDomain: String,
    internal val label: String,
) {
    KEY_PACKAGE("vault-key-package-wrapping-v1", "key package wrapping key"),
    PAIR_STATE("vault-pair-state-wrapping-v1", "pair state wrapping key"),
    PAIR_OUTBOX("vault-pair-outbox-wrapping-v1", "pair outbox wrapping key"),
    PAIR_INBOX("vault-pair-inbox-wrapping-v1", "pair inbox wrapping key"),
}

internal class KeyPackageWrappingKeyException(
    message: String = "key package wrapping key unavailable",
) : Exception(message)

/**
 * Encrypted scoped wrapping keys for locally issued KeyPackages. The file name
 * and AAD are derived from the scope, and only ciphertext is persisted. A key
 * is generated only when no journal database exists for the same scope; a
 * missing key with an existing journal, or any corrupt/unknown key file, fails
 * closed and is never replaced automatically.
 */
internal class KeyPackageWrappingKeyStore(
    private val root: File,
    scopeId: String,
    private val journalDatabaseFile: File,
    private val cipher: SessionCipher,
    private val checkSession: () -> Unit = {},
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val random: SecureRandom = SecureRandom(),
    private val domain: WrappingKeyDomain = WrappingKeyDomain.KEY_PACKAGE,
) {
    private val scope: String = requireScope(scopeId)
    private val label: String = domain.label
    private val aad = "${domain.aadDomain}:$scope".encodeToByteArray()
    internal val file: File = File(root, DeviceIdentityCrypto.sha256Hex(aad))
    internal val lockFile: File = File(root, ".${file.name}.lock")
    private val temporaryFile: File = File(root, file.name + ".tmp")
    private val processLock: Mutex
        get() = PROCESS_LOCKS[
            Math.floorMod(file.absoluteFile.normalize().path.hashCode(), PROCESS_LOCKS.size),
        ]

    /** Provides a temporary copy of the key and always wipes it afterwards. */
    suspend fun <T> withKey(block: suspend (ByteArray) -> T): T = withKey(allowCreate = true, block = block)

    /** Recovery path cannot generate a replacement, even if a DB disappears before key access. */
    internal suspend fun <T> withKey(allowCreate: Boolean, block: suspend (ByteArray) -> T): T {
        currentCoroutineContext().ensureActive()
        if (!allowCreate && !Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw KeyPackageWrappingKeyException("$label is missing")
        }
        val key = withContext(NonCancellable) {
            locked { loadOrCreateLocked(allowCreate) }
        }
        try {
            currentCoroutineContext().ensureActive()
            checkSession()
            val result = block(key)
            checkSession()
            return result
        } finally {
            key.fill(0)
        }
    }

    private suspend fun <T> locked(action: () -> T): T = withContext(io) {
        processLock.withLock {
            try {
                ensureRootDirectory()
                RandomAccessFile(lockFile, "rw").use { handle ->
                    val lock = try {
                        handle.channel.tryLock()
                    } catch (e: OverlappingFileLockException) {
                        throw KeyPackageWrappingKeyException("$label is already locked")
                    } catch (e: IOException) {
                        throw KeyPackageWrappingKeyException("cannot lock $label")
                    } ?: throw KeyPackageWrappingKeyException("$label is already locked")
                    try {
                        checkSession()
                        action()
                    } finally {
                        runCatching { lock.release() }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: KeyPackageWrappingKeyException) {
                throw e
            } catch (e: DeviceIdentityException) {
                throw e
            } catch (e: Exception) {
                throw KeyPackageWrappingKeyException("$label unavailable")
            }
        }
    }

    private fun loadOrCreateLocked(allowCreate: Boolean): ByteArray {
        if (!allowCreate && !Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw KeyPackageWrappingKeyException("$label is missing")
        }
        if (file.exists()) {
            if (!file.isFile) throw KeyPackageWrappingKeyException("invalid $label file")
            val ciphertext = readBoundedLocked()
            val plaintext = try {
                decryptLocked(ciphertext)
            } finally {
                ciphertext.fill(0)
            }
            if (plaintext.size != KEY_PACKAGE_WRAPPING_KEY_BYTES) {
                plaintext.fill(0)
                throw KeyPackageWrappingKeyException("invalid $label")
            }
            return plaintext
        }
        if (!allowCreate || journalExistsLocked()) {
            throw KeyPackageWrappingKeyException("$label is missing")
        }
        val key = ByteArray(KEY_PACKAGE_WRAPPING_KEY_BYTES).also(random::nextBytes)
        try {
            val ciphertext = try {
                encryptLocked(key)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                if (e is KeyPackageWrappingKeyException) throw e
                throw KeyPackageWrappingKeyException("cannot encrypt $label")
            }
            if (ciphertext.isEmpty() || ciphertext.size > MAX_FILE_BYTES) {
                ciphertext.fill(0)
                throw KeyPackageWrappingKeyException("invalid $label ciphertext")
            }
            try {
                writeAtomicallyLocked(ciphertext)
            } finally {
                ciphertext.fill(0)
            }
            return key
        } catch (e: Exception) {
            key.fill(0)
            throw e
        }
    }

    private fun readBoundedLocked(): ByteArray {
        val length = file.length()
        if (length <= 0L || length > MAX_FILE_BYTES) {
            throw KeyPackageWrappingKeyException("invalid $label file")
        }
        return try {
            FileInputStream(file).use { input ->
                val buffer = ByteArray(MAX_FILE_BYTES + 1)
                var total = 0
                while (total < buffer.size) {
                    val read = input.read(buffer, total, buffer.size - total)
                    if (read < 0) break
                    total += read
                }
                if (total == 0 || total > MAX_FILE_BYTES) {
                    throw KeyPackageWrappingKeyException("invalid $label file")
                }
                buffer.copyOf(total)
            }
        } catch (e: KeyPackageWrappingKeyException) {
            throw e
        } catch (e: IOException) {
            throw KeyPackageWrappingKeyException("cannot read $label")
        }
    }

    private fun decryptLocked(ciphertext: ByteArray): ByteArray =
        try {
            cipher.decrypt(ciphertext, aad)
        } catch (e: AEADBadTagException) {
            throw KeyPackageWrappingKeyException("$label is corrupt")
        } catch (e: UnreadableSessionException) {
            throw KeyPackageWrappingKeyException("$label is unreadable")
        } catch (e: Exception) {
            throw KeyPackageWrappingKeyException("cannot decrypt $label")
        }

    private fun encryptLocked(key: ByteArray): ByteArray =
        try {
            cipher.encrypt(key, aad)
        } catch (e: Exception) {
            throw KeyPackageWrappingKeyException("cannot encrypt $label")
        }

    private fun writeAtomicallyLocked(bytes: ByteArray) {
        try {
            FileOutputStream(temporaryFile).use { output ->
                output.write(bytes)
                output.flush()
                output.fd.sync()
            }
            if (file.exists() || journalExistsLocked()) throw KeyPackageWrappingKeyException("$label unavailable")
            checkSession()
            Files.move(
                temporaryFile.toPath(),
                file.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
            )
            FileChannel.open(root.toPath(), StandardOpenOption.READ).use { it.force(true) }
            checkSession()
        } catch (e: IOException) {
            runCatching { temporaryFile.delete() }
            throw KeyPackageWrappingKeyException("cannot persist $label")
        }
    }

    private fun journalExistsLocked(): Boolean =
        journalDatabaseFile.exists() ||
            File(journalDatabaseFile.path + "-journal").exists() ||
            File(journalDatabaseFile.path + "-wal").exists() ||
            File(journalDatabaseFile.path + "-shm").exists()

    private fun ensureRootDirectory() {
        if (!root.isDirectory && !root.mkdirs() && !root.isDirectory) {
            throw KeyPackageWrappingKeyException("cannot create $label directory")
        }
    }

    private companion object {
        const val MAX_FILE_BYTES = 4096
        const val MAX_SCOPE_CHARS = 512
        val PROCESS_LOCKS = Array(64) { Mutex() }

        fun requireScope(scopeId: String): String {
            require(scopeId.isNotEmpty() && scopeId.length <= MAX_SCOPE_CHARS) {
                "invalid key package wrapping scope"
            }
            require(scopeId.encodeToByteArray(throwOnInvalidSequence = true).size <= MAX_SCOPE_CHARS) {
                "invalid key package wrapping scope"
            }
            return scopeId
        }
    }
}
