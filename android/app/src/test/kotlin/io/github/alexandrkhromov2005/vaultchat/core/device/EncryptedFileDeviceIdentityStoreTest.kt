package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import io.github.alexandrkhromov2005.vaultchat.core.session.UnreadableSessionException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.RandomAccessFile
import java.security.ProviderException
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class EncryptedFileDeviceIdentityStoreTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val server = "https://vault.example"
    private val otherServer = "https://other.example"
    private val userId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val otherUserId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val otherDeviceId = "44444444-4444-4444-8444-444444444444"
    private val enrolledAt = "2026-12-18T12:00:00Z"
    private val json = Json

    @Test
    fun createPersistsBeforeReturningAndRestartReusesTheSameKey() = runBlocking {
        val root = folder.newFolder()
        val key = SyntheticJceCipher.newKey()
        val firstCipher = SyntheticJceCipher(key)
        val first = store(root, cipher = firstCipher)

        val created = first.create()

        assertEquals(DeviceIdentityState.LOCAL, created.state)
        assertEquals(server, created.server)
        assertEquals(userId, created.userId)
        assertTrue(DeviceIdentityCrypto.isCanonicalUuid(created.deviceId))
        assertEquals(32, created.publicKey.size)
        assertEquals(DeviceIdentityCrypto.fingerprint(created.publicKey), created.fingerprint)
        assertNull(created.enrolledAt)
        assertEquals(1, firstCipher.encryptCalls)
        assertEquals(listOf(32), firstCipher.encryptInputSizes)
        val seed = firstCipher.encryptInputSnapshots.single()
        assertArrayEquals(created.publicKey, DeviceIdentityCrypto.derivePublicKey(seed))
        assertTrue("temporary seed was not cleared", firstCipher.lastEncryptInput!!.all { it == 0.toByte() })
        assertTrue(first.identityFile.exists())
        assertTrue(first.identityFile.length() <= EncryptedFileDeviceIdentityStore.MAX_FILE_BYTES)
        assertFalse(File(first.identityFile.parentFile, first.identityFile.name + ".tmp").exists())

        val onDisk = first.identityFile.readText()
        assertFalse(onDisk.contains(Base64.getEncoder().encodeToString(seed)))
        assertFalse(onDisk.contains(seed.toHex()))
        assertFalse(created.toString().contains(Base64.getEncoder().encodeToString(seed)))
        val record = json.parseToJsonElement(onDisk) as JsonObject
        assertEquals(JsonPrimitive(1), record["version"])
        assertEquals(JsonPrimitive("local"), record["state"])
        assertEquals(JsonNull, record["enrolled_at"])
        assertTrue(record.containsKey("encrypted_seed"))
        seed.fill(0)

        val bytesBefore = first.identityFile.readBytes()
        val secondCipher = SyntheticJceCipher(key)
        val second = store(root, cipher = secondCipher)
        assertEquals(created, second.load())
        assertEquals(created, second.create())
        assertArrayEquals(bytesBefore, second.identityFile.readBytes())
        assertEquals(0, secondCipher.encryptCalls)

        val challenge = ByteArray(32) { 0x22 }
        val firstSignature = first.signEnrollment(userId, created.deviceId, created.publicKey, challenge)
        val secondSignature = second.signEnrollment(userId, created.deviceId, created.publicKey, challenge)
        assertEquals(64, firstSignature.size)
        assertArrayEquals(firstSignature, secondSignature)
        val statement = DeviceIdentityCrypto.canonicalEnrollmentStatement(
            userId, created.deviceId, challenge, created.publicKey,
        )
        assertTrue(DeviceIdentityCrypto.verifyEnrollmentStatement(created.publicKey, statement, firstSignature))
        assertTrue(secondCipher.lastDecryptOutput!!.all { it == 0.toByte() })
        assertTrue(firstCipher.lastDecryptOutput!!.all { it == 0.toByte() })
    }

    @Test
    fun createNeverOverwritesAnExistingPendingOrCorruptIdentity() = runBlocking {
        val root = folder.newFolder()
        val key = SyntheticJceCipher.newKey()
        val cipher = SyntheticJceCipher(key)
        val store = store(root, cipher = cipher)
        val created = store.create()

        val begun = store.beginForget() as BeginForgetResult.Pending
        val tombstoneBytes = store.identityFile.readBytes()
        val encryptCalls = cipher.encryptCalls
        expectPending { store.create() }
        assertArrayEquals(tombstoneBytes, store.identityFile.readBytes())
        assertEquals(encryptCalls, cipher.encryptCalls)
        assertEquals(0, cipher.destroyCalls)

        val corruptBytes = "{\"version\":1}".encodeToByteArray()
        store.identityFile.writeBytes(corruptBytes)
        expectCorrupt { store.load() }
        expectCorrupt { store.create() }
        assertArrayEquals(corruptBytes, store.identityFile.readBytes())
        assertFalse(cipher.destroyed)
        assertEquals(0, cipher.destroyCalls)
        assertEquals(DeviceIdentityState.REVOCATION_PENDING, begun.identity.state)
        assertEquals(created.deviceId, begun.identity.deviceId)
    }

    @Test
    fun changedOrUnreadableKeyFailsClosedWithoutRotating() = runBlocking {
        val root = folder.newFolder()
        val firstCipher = SyntheticJceCipher()
        val first = store(root, cipher = firstCipher)
        val created = first.create()
        val originalBytes = first.identityFile.readBytes()

        val secondCipher = SyntheticJceCipher()
        val second = store(root, cipher = secondCipher)
        expectCorrupt { second.load() }
        expectCorrupt { second.create() }
        expectCorrupt { second.signEnrollment(userId, created.deviceId, created.publicKey, ByteArray(32)) }
        expectCorrupt { second.markRegistered(created.deviceId, created.publicKey, enrolledAt) }
        expectCorrupt { second.beginForget() }
        expectCorrupt { second.completeForget(created.deviceId) }
        assertArrayEquals(originalBytes, second.identityFile.readBytes())
        assertFalse(secondCipher.destroyed)
        assertEquals(0, secondCipher.destroyCalls)

        firstCipher.decryptFailure = UnreadableSessionException("missing device key")
        expectCorrupt { first.load() }
        assertArrayEquals(originalBytes, first.identityFile.readBytes())
        assertEquals(0, firstCipher.destroyCalls)
    }

    @Test
    fun tamperedMetadataAndCiphertextFailClosedAndPreserveFile() = runBlocking {
        val metadataCases: List<Pair<String, (MutableMap<String, JsonElement>) -> Unit>> = listOf(
            "format version" to { fields -> fields["version"] = JsonPrimitive(2) },
            "unknown state" to { fields -> fields["state"] = JsonPrimitive("other") },
            "state and enrolledAt" to { fields ->
                fields["state"] = JsonPrimitive("registered")
                fields["enrolled_at"] = JsonPrimitive(enrolledAt)
            },
            "enrolledAt on local state" to { fields -> fields["enrolled_at"] = JsonPrimitive(enrolledAt) },
            "device id" to { fields -> fields["device_id"] = JsonPrimitive(otherDeviceId) },
            "user id" to { fields -> fields["user_id"] = JsonPrimitive(otherUserId) },
            "server" to { fields -> fields["server"] = JsonPrimitive(otherServer) },
            "fingerprint" to { fields -> fields["fingerprint"] = JsonPrimitive("ab".repeat(32)) },
            "public key and fingerprint" to { fields ->
                val otherKey = DeviceIdentityCrypto.derivePublicKey(ByteArray(32) { 0x19 })
                fields["public_key"] = JsonPrimitive(Base64.getEncoder().encodeToString(otherKey))
                fields["fingerprint"] = JsonPrimitive(DeviceIdentityCrypto.fingerprint(otherKey))
            },
            "short public key" to { fields ->
                fields["public_key"] = JsonPrimitive(Base64.getEncoder().encodeToString(ByteArray(31)))
            },
            "non-canonical base64 public key" to { fields -> fields["public_key"] = JsonPrimitive("!!!!") },
            "public key with non-zero base64 padding bits" to { fields ->
                val encoded = (fields["public_key"] as JsonPrimitive).content
                val decoded = Base64.getDecoder().decode(encoded)
                assertTrue(encoded.endsWith("="))
                val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                val lastDataIndex = alphabet.indexOf(encoded[encoded.length - 2])
                assertEquals(0, lastDataIndex and 0x3)
                val nonCanonical = encoded.substring(0, encoded.length - 2) + alphabet[lastDataIndex + 1] + "="
                assertNotEquals(encoded, nonCanonical)
                assertArrayEquals(decoded, Base64.getDecoder().decode(nonCanonical))
                fields["public_key"] = JsonPrimitive(nonCanonical)
            },
            "tampered encrypted seed" to { fields ->
                val ciphertext = Base64.getDecoder().decode((fields["encrypted_seed"] as JsonPrimitive).content)
                ciphertext[0] = (ciphertext[0].toInt() xor 1).toByte()
                fields["encrypted_seed"] = JsonPrimitive(Base64.getEncoder().encodeToString(ciphertext))
            },
            "empty encrypted seed" to { fields -> fields["encrypted_seed"] = JsonPrimitive("") },
            "extra field" to { fields -> fields["extra"] = JsonPrimitive("x") },
            "missing field" to { fields -> fields.remove("fingerprint") },
        )
        for ((name, edit) in metadataCases) {
            assertCorruptAndPreserved(name) { bytes ->
                val original = json.parseToJsonElement(bytes.decodeToString()) as JsonObject
                val fields = original.toMutableMap()
                edit(fields)
                json.encodeToString(JsonElement.serializer(), JsonObject(fields)).encodeToByteArray()
            }
        }

        val byteCases: List<Pair<String, (ByteArray) -> ByteArray>> = listOf(
            "truncated file" to { it.copyOf(it.size / 2) },
            "empty file" to { ByteArray(0) },
            "oversized file" to { ByteArray(EncryptedFileDeviceIdentityStore.MAX_FILE_BYTES + 1) },
            "malformed JSON" to { "{".encodeToByteArray() },
            "invalid UTF-8" to { byteArrayOf(0x7b, 0xff.toByte(), 0x7d) },
        )
        for ((name, transform) in byteCases) {
            assertCorruptAndPreserved(name, transform)
        }
    }

    @Test
    fun crossAccountServerAndWrongAadFailClosed() = runBlocking {
        val root = folder.newFolder()
        val key = SyntheticJceCipher.newKey()
        val sourceCipher = SyntheticJceCipher(key)
        val source = store(root, cipher = sourceCipher)
        source.create()
        val sourceBytes = source.identityFile.readBytes()

        val otherAccountCipher = SyntheticJceCipher(key)
        val otherAccount = store(root, userId = otherUserId, cipher = otherAccountCipher)
        assertNotEquals(source.identityFile.name, otherAccount.identityFile.name)
        otherAccount.identityFile.writeBytes(sourceBytes)
        expectCorrupt { otherAccount.load() }
        expectCorrupt { otherAccount.create() }
        assertArrayEquals(sourceBytes, otherAccount.identityFile.readBytes())
        assertEquals(0, otherAccountCipher.encryptCalls)
        assertEquals(0, otherAccountCipher.destroyCalls)

        val otherServerCipher = SyntheticJceCipher(key)
        val otherServerStore = store(root, server = otherServer, cipher = otherServerCipher)
        assertNotEquals(source.identityFile.name, otherServerStore.identityFile.name)
        otherServerStore.identityFile.writeBytes(sourceBytes)
        expectCorrupt { otherServerStore.load() }
        expectCorrupt { otherServerStore.create() }
        assertArrayEquals(sourceBytes, otherServerStore.identityFile.readBytes())
        assertEquals(0, otherServerCipher.encryptCalls)

        val wrongAadCipher = WrongAadCipher(SyntheticJceCipher(key))
        val wrongAad = store(root, cipher = wrongAadCipher)
        expectCorrupt { wrongAad.load() }
        assertArrayEquals(sourceBytes, wrongAad.identityFile.readBytes())
    }

    @Test
    fun registeredTransitionIsIdempotentAndPreservesTheKey() = runBlocking {
        val root = folder.newFolder()
        val key = SyntheticJceCipher.newKey()
        val cipher = SyntheticJceCipher(key)
        val store = store(root, cipher = cipher)
        val local = store.create()
        val localBytes = store.identityFile.readBytes()

        val registered = store.markRegistered(local.deviceId, local.publicKey, enrolledAt)
        assertEquals(DeviceIdentityState.REGISTERED, registered.state)
        assertEquals(enrolledAt, registered.enrolledAt)
        assertEquals(local.deviceId, registered.deviceId)
        assertArrayEquals(local.publicKey, registered.publicKey)
        assertEquals(local.fingerprint, registered.fingerprint)
        assertFalse(localBytes.contentEquals(store.identityFile.readBytes()))
        assertEquals(registered, store.load())

        val challenge = ByteArray(32) { 0x33 }
        val signature = store.signEnrollment(userId, local.deviceId, local.publicKey, challenge)
        assertTrue(
            DeviceIdentityCrypto.verifyEnrollmentStatement(
                registered.publicKey,
                DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, local.deviceId, challenge, registered.publicKey),
                signature,
            ),
        )

        val registeredBytes = store.identityFile.readBytes()
        val encryptCalls = cipher.encryptCalls
        assertEquals(registered, store.markRegistered(local.deviceId, local.publicKey, enrolledAt))
        assertEquals(registered, store.markRegistered(local.deviceId, local.publicKey, "2027-01-01T00:00:00Z"))
        assertArrayEquals(registeredBytes, store.identityFile.readBytes())
        assertEquals(encryptCalls, cipher.encryptCalls)

        expectMismatch { store.markRegistered(otherDeviceId, local.publicKey, enrolledAt) }
        expectMismatch {
            store.markRegistered(local.deviceId, DeviceIdentityCrypto.derivePublicKey(ByteArray(32) { 0x19 }), enrolledAt)
        }
        assertRejected { store.markRegistered(local.deviceId, local.publicKey, "not-a-timestamp") }
        assertArrayEquals(registeredBytes, store.identityFile.readBytes())

        store.beginForget()
        expectPending { store.markRegistered(local.deviceId, local.publicKey, enrolledAt) }
        val missing = store(folder.newFolder(), cipher = SyntheticJceCipher())
        expectMissing { missing.markRegistered(local.deviceId, local.publicKey, enrolledAt) }
        assertFalse(missing.identityFile.exists())
    }

    @Test
    fun beginForgetPersistsTombstoneBeforeNetworkAndCompleteForgetCleansUpAfterSuccess() = runBlocking {
        val root = folder.newFolder()
        val key = SyntheticJceCipher.newKey()
        val cipher = SyntheticJceCipher(key)
        val store = store(root, cipher = cipher)
        val created = store.create()
        val registered = store.markRegistered(created.deviceId, created.publicKey, enrolledAt)

        val started = store.beginForget()
        assertTrue(started is BeginForgetResult.Pending)
        val pending = (started as BeginForgetResult.Pending).identity
        assertEquals(DeviceIdentityState.REVOCATION_PENDING, pending.state)
        assertEquals(registered.deviceId, pending.deviceId)
        assertArrayEquals(registered.publicKey, pending.publicKey)
        assertEquals(registered.fingerprint, pending.fingerprint)
        assertEquals(registered.enrolledAt, pending.enrolledAt)
        assertTrue(store.identityFile.exists())
        assertFalse(cipher.destroyed)
        assertEquals(0, cipher.destroyCalls)
        assertEquals(0, cipher.encryptInputSizes.last())
        assertTrue(cipher.lastDecryptOutput!!.all { it == 0.toByte() })
        val tombstoneJson = json.parseToJsonElement(store.identityFile.readText()) as JsonObject
        val encryptedSeed = Base64.getDecoder().decode((tombstoneJson["encrypted_seed"] as JsonPrimitive).content)
        assertEquals(28, encryptedSeed.size)
        assertEquals(pending, store.load())
        expectPending { store.create() }
        expectPending { store.signEnrollment(userId, registered.deviceId, registered.publicKey, ByteArray(32)) }

        // A network revocation has not happened yet, so the tombstone stays.
        val tombstoneBytes = store.identityFile.readBytes()
        val encryptCalls = cipher.encryptCalls
        val retried = store.beginForget() as BeginForgetResult.Pending
        assertEquals(pending, retried.identity)
        assertArrayEquals(tombstoneBytes, store.identityFile.readBytes())
        assertEquals(encryptCalls, cipher.encryptCalls)
        assertTrue(cipher.lastDecryptOutput!!.all { it == 0.toByte() })

        // Wrong device or a non-tombstone may not complete cleanup.
        expectMismatch { store.completeForget(otherDeviceId) }
        assertTrue(store.identityFile.exists())
        assertFalse(cipher.destroyed)

        // Simulate the server revoke succeeding; only then complete locally.
        val revokeResult = runCatching { true }
        assertTrue(revokeResult.getOrThrow())
        store.completeForget(registered.deviceId)
        assertFalse(store.identityFile.exists())
        assertTrue(cipher.destroyed)
        assertEquals(1, cipher.destroyCalls)
        assertNull(store.load())
        assertEquals(BeginForgetResult.None, store.beginForget())
    }

    @Test
    fun completeForgetRefusesActiveIdentityAndAbsentForgetIsNoop() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher = cipher)
        val created = store.create()
        val bytes = store.identityFile.readBytes()

        expectMismatch { store.completeForget(created.deviceId) }
        expectMismatch { store.completeForgetWithoutFile() }
        assertArrayEquals(bytes, store.identityFile.readBytes())
        assertFalse(cipher.destroyed)
        assertEquals(0, cipher.destroyCalls)
        assertEquals(created, store.load())

        val absentCipher = SyntheticJceCipher()
        val absent = store(folder.newFolder(), cipher = absentCipher)
        assertEquals(BeginForgetResult.None, absent.beginForget())
        assertFalse(absentCipher.destroyed)
        assertEquals(0, absentCipher.destroyCalls)
        expectMissing { absent.signEnrollment(userId, created.deviceId, created.publicKey, ByteArray(32)) }

        val cleanupCipher = SyntheticJceCipher()
        val cleanup = store(folder.newFolder(), cipher = cleanupCipher)
        cleanup.completeForget(created.deviceId)
        assertTrue(cleanupCipher.destroyed)
    }

    @Test
    fun completeForgetRetriesKeyDestructionAfterDeletingTombstone() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher = cipher)
        val created = store.create()
        store.beginForget()

        cipher.failDestroy = ProviderException("keystore busy")
        expectStorage { store.completeForget(created.deviceId) }
        assertFalse(store.identityFile.exists())
        assertFalse(cipher.destroyed)
        assertEquals(1, cipher.destroyCalls)

        cipher.failDestroy = null
        store.completeForget(created.deviceId)
        assertTrue(cipher.destroyed)
        assertEquals(2, cipher.destroyCalls)
        assertNull(store.load())
        assertFalse(store.identityFile.exists())
    }

    @Test
    fun externallyHeldStoreLockFailsTransientlyAndSucceedsAfterRelease() = runBlocking {
        val root = folder.newFolder()
        val store = store(root, cipher = SyntheticJceCipher())
        val created = store.create()

        RandomAccessFile(store.lockFile, "rw").use { holder ->
            val lock = holder.channel.lock()
            try {
                expectStorage { store.load() }
            } finally {
                lock.release()
            }
        }

        assertEquals(created, store.load())
    }

    @Test
    fun transientKeyOrIoFailuresRemainDistinguishableAndKeepTheFile() = runBlocking {
        val root = folder.newFolder()
        val key = SyntheticJceCipher.newKey()
        val cipher = SyntheticJceCipher(key)
        val store = store(root, cipher = cipher)
        val created = store.create()
        val bytes = store.identityFile.readBytes()

        cipher.decryptFailure = ProviderException("keystore busy")
        expectStorage { store.load() }
        expectStorage { store.signEnrollment(userId, created.deviceId, created.publicKey, ByteArray(32)) }
        expectStorage { store.markRegistered(created.deviceId, created.publicKey, enrolledAt) }
        expectStorage { store.beginForget() }
        expectStorage { store.completeForget(created.deviceId) }
        assertArrayEquals(bytes, store.identityFile.readBytes())
        assertFalse(cipher.destroyed)
        assertEquals(0, cipher.destroyCalls)
        cipher.decryptFailure = null
        assertEquals(created, store.load())

        // A fresh create whose encryption fails leaves no identity or key behind.
        val failedCipher = SyntheticJceCipher(key)
        failedCipher.encryptFailure = ProviderException("keystore busy")
        val failedStore = store(folder.newFolder(), cipher = failedCipher)
        expectStorage { failedStore.create() }
        assertFalse(failedStore.identityFile.exists())
        assertFalse(File(failedStore.identityFile.parentFile, failedStore.identityFile.name + ".tmp").exists())
        assertFalse(failedCipher.destroyed)
        assertTrue(failedCipher.lastEncryptInput!!.all { it == 0.toByte() })

        // A failed tombstone write leaves the active identity readable.
        cipher.encryptFailure = ProviderException("keystore busy")
        expectStorage { store.beginForget() }
        assertArrayEquals(bytes, store.identityFile.readBytes())
        assertFalse(cipher.destroyed)
        cipher.encryptFailure = null
        assertEquals(created, store.load())
    }

    @Test
    fun concurrentCreateAndLoadShareOneIdentity() = runBlocking {
        val root = folder.newFolder()
        val key = SyntheticJceCipher.newKey()
        val ciphers = List(8) { SyntheticJceCipher(key) }
        val stores = ciphers.map { store(root, cipher = it) }

        val results = stores.mapIndexed { index, store ->
            async(Dispatchers.Default) {
                if (index % 2 == 0) store.create() else (store.load() ?: store.create())
            }
        }.awaitAll()

        val identity = results.first()
        assertTrue(results.all { it == identity })
        assertEquals(1, ciphers.sumOf { it.encryptCalls })
        assertEquals(1, stores.map { it.identityFile }.distinct().size)
        assertTrue(stores.all { it.identityFile.exists() })
        assertTrue(stores.none { File(root, it.identityFile.name + ".tmp").exists() })
        assertTrue(stores.first().identityFile.length() <= EncryptedFileDeviceIdentityStore.MAX_FILE_BYTES)
        assertEquals(0, ciphers.sumOf { it.destroyCalls })
    }

    private fun store(
        root: File,
        server: String = this.server,
        userId: String = this.userId,
        cipher: SessionCipher = SyntheticJceCipher(),
    ) = EncryptedFileDeviceIdentityStore(
        rootDir = root,
        server = server,
        userId = userId,
        cipher = cipher,
        io = Dispatchers.IO,
    )

    private suspend fun assertCorruptAndPreserved(name: String, transform: (ByteArray) -> ByteArray) {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher = cipher)
        val created = store.create()
        val tampered = transform(store.identityFile.readBytes())
        store.identityFile.writeBytes(tampered)

        expectCorrupt { store.load() }
        expectCorrupt { store.create() }
        expectCorrupt { store.signEnrollment(userId, created.deviceId, created.publicKey, ByteArray(32)) }
        expectCorrupt { store.markRegistered(created.deviceId, created.publicKey, enrolledAt) }
        expectCorrupt { store.beginForget() }
        assertArrayEquals("$name: file changed", tampered, store.identityFile.readBytes())
        assertFalse("$name: cipher destroyed", cipher.destroyed)
        assertEquals("$name: key rotated", 0, cipher.destroyCalls)
    }

    private suspend fun expectCorrupt(block: suspend () -> Unit) {
        try {
            block()
        } catch (_: DeviceIdentityCorruptException) {
            return
        }
        fail("expected DeviceIdentityCorruptException")
    }

    private suspend fun expectStorage(block: suspend () -> Unit) {
        try {
            block()
        } catch (_: DeviceIdentityStorageException) {
            return
        }
        fail("expected DeviceIdentityStorageException")
    }

    private suspend fun expectMismatch(block: suspend () -> Unit) {
        try {
            block()
        } catch (_: DeviceIdentityMismatchException) {
            return
        }
        fail("expected DeviceIdentityMismatchException")
    }

    private suspend fun expectPending(block: suspend () -> Unit) {
        try {
            block()
        } catch (_: DeviceIdentityRevocationPendingException) {
            return
        }
        fail("expected DeviceIdentityRevocationPendingException")
    }

    private suspend fun expectMissing(block: suspend () -> Unit) {
        try {
            block()
        } catch (_: DeviceIdentityMissingException) {
            return
        }
        fail("expected DeviceIdentityMissingException")
    }

    private suspend fun assertRejected(block: suspend () -> Unit) {
        try {
            block()
        } catch (_: IllegalArgumentException) {
            return
        }
        fail("expected IllegalArgumentException")
    }
}

private class WrongAadCipher(private val delegate: SessionCipher) : SessionCipher {
    override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray =
        delegate.encrypt(plaintext, associatedData)

    override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray =
        delegate.decrypt(ciphertext, associatedData + 0)

    override fun destroyKey() = delegate.destroyKey()
}

/**
 * AES-GCM in the JDK's provider, standing in for the Android Keystore cipher.
 * The provider is named so Robolectric's providers in the same JVM do not
 * shadow it.
 */
internal class SyntheticJceCipher(initialKey: SecretKey = newKey()) : SessionCipher {
    private var key: SecretKey = initialKey
    var destroyed = false
        private set
    var destroyCalls = 0
        private set
    var encryptCalls = 0
        private set
    var decryptCalls = 0
        private set
    val encryptInputSizes = mutableListOf<Int>()
    val encryptInputSnapshots = mutableListOf<ByteArray>()
    var lastEncryptInput: ByteArray? = null
    var lastDecryptOutput: ByteArray? = null
    var encryptFailure: Exception? = null
    var decryptFailure: Exception? = null
    var failDestroy: Exception? = null

    override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        encryptCalls++
        encryptInputSizes.add(plaintext.size)
        encryptInputSnapshots.add(plaintext.copyOf())
        lastEncryptInput = plaintext
        encryptFailure?.let { throw it }
        val iv = ByteArray(IV_BYTES).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION, PROVIDER)
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(associatedData)
        return iv + cipher.doFinal(plaintext)
    }

    override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
        decryptCalls++
        decryptFailure?.let { throw it }
        if (ciphertext.size < IV_BYTES + TAG_BITS / 8) throw AEADBadTagException("ciphertext too short")
        val cipher = Cipher.getInstance(TRANSFORMATION, PROVIDER)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, ciphertext, 0, IV_BYTES))
        cipher.updateAAD(associatedData)
        val plaintext = cipher.doFinal(ciphertext, IV_BYTES, ciphertext.size - IV_BYTES)
        lastDecryptOutput = plaintext
        return plaintext
    }

    override fun destroyKey() {
        destroyCalls++
        failDestroy?.let { throw it }
        destroyed = true
        key = newKey()
    }

    companion object {
        private const val PROVIDER = "SunJCE"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_BYTES = 12
        private const val TAG_BITS = 128

        fun newKey(): SecretKey = KeyGenerator.getInstance("AES", PROVIDER).apply { init(256) }.generateKey()
    }
}
