package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.alexandrkhromov2005.vaultchat.core.session.KeystoreSessionCipher
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import java.util.Base64
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class EncryptedFileDeviceIdentityStoreInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val server = "https://vault-device-test-${UUID.randomUUID()}.example"
    private val userId = UUID.randomUUID().toString()
    private val alias = "vault-chat-device-instrumented-${UUID.randomUUID()}"
    private lateinit var rootDir: File

    @Before
    fun setUp() {
        rootDir = File(context.noBackupFilesDir, "device-identity-instrumented-${UUID.randomUUID()}")
    }

    @After
    fun cleanUp() {
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        }
        if (::rootDir.isInitialized) {
            runCatching { rootDir.deleteRecursively() }
        }
    }

    @Test
    fun androidKeystoreAesWrappingCoversLifecycleTamperAndForget() = runBlocking {
        val firstCipher = KeystoreSessionCipher(alias)
        val first = store(firstCipher)
        val created = first.create()

        assertEquals(DeviceIdentityState.LOCAL, created.state)
        assertEquals(server, created.server)
        assertEquals(userId, created.userId)
        assertTrue(DeviceIdentityCrypto.isCanonicalUuid(created.deviceId))
        assertEquals(DeviceIdentityCrypto.PUBLIC_KEY_BYTES, created.publicKey.size)
        assertEquals(DeviceIdentityCrypto.fingerprint(created.publicKey), created.fingerprint)
        assertNull(created.enrolledAt)
        assertTrue("AndroidKeyStore key was not created", keyStoreContains(alias))
        val identityFile = singleIdentityFile(rootDir)
        assertTrue("identity file was not persisted before return", identityFile.isFile)
        assertTrue(identityFile.length() in 1L..EncryptedFileDeviceIdentityStore.MAX_FILE_BYTES.toLong())
        assertFalse(File(identityFile.parentFile, identityFile.name + ".tmp").exists())

        val restarted = store(KeystoreSessionCipher(alias))
        assertEquals(created, restarted.load())
        val originalBytes = identityFile.readBytes()
        assertEquals(created, restarted.create())
        assertArrayEquals(originalBytes, identityFile.readBytes())

        val challenge = ByteArray(DeviceIdentityCrypto.CHALLENGE_BYTES) { 0x42 }
        val signature = restarted.signEnrollment(userId, created.deviceId, created.publicKey, challenge)
        val statement = DeviceIdentityCrypto.canonicalEnrollmentStatement(
            userId,
            created.deviceId,
            challenge,
            created.publicKey,
        )
        assertEquals(DeviceIdentityCrypto.SIGNATURE_BYTES, signature.size)
        assertTrue(DeviceIdentityCrypto.verifyEnrollmentStatement(created.publicKey, statement, signature))
        assertArrayEquals(
            first.signEnrollment(userId, created.deviceId, created.publicKey, challenge),
            signature,
        )

        val tampered = tamperEncryptedSeed(originalBytes)
        assertFalse(originalBytes.contentEquals(tampered))
        identityFile.writeBytes(tampered)
        expectCorrupt { restarted.load() }
        assertArrayEquals("tampered bytes were not preserved", tampered, identityFile.readBytes())
        assertTrue(keyStoreContains(alias))
        identityFile.writeBytes(originalBytes)
        assertEquals(created, restarted.load())

        val otherUserId = UUID.randomUUID().toString()
        val otherAccount = store(KeystoreSessionCipher(alias), userId = otherUserId)
        otherAccount.create()
        val otherFile = rootDir.listFiles().orEmpty()
            .single { it.name.endsWith(".json") && it != identityFile }
        otherFile.writeBytes(originalBytes)
        expectCorrupt { otherAccount.load() }
        assertArrayEquals(originalBytes, otherFile.readBytes())

        // Reusing the same key isolates AAD verification to the changed user_id.
        val wrongAad = rewriteJsonField(originalBytes, "user_id", otherUserId)
        otherFile.writeBytes(wrongAad)
        expectCorrupt { otherAccount.load() }
        assertArrayEquals(wrongAad, otherFile.readBytes())

        val begun = restarted.beginForget()
        assertTrue(begun is BeginForgetResult.Pending)
        val pending = (begun as BeginForgetResult.Pending).identity
        assertEquals(DeviceIdentityState.REVOCATION_PENDING, pending.state)
        assertEquals(created.deviceId, pending.deviceId)
        assertArrayEquals(created.publicKey, pending.publicKey)
        assertEquals(created.fingerprint, pending.fingerprint)
        assertNull(pending.enrolledAt)
        assertTrue(identityFile.exists())
        val tombstoneRecord = json.parseToJsonElement(identityFile.readText()) as JsonObject
        assertEquals(JsonPrimitive("revocation_pending"), tombstoneRecord["state"])
        val tombstoneSeed = Base64.getDecoder()
            .decode((tombstoneRecord.getValue("encrypted_seed") as JsonPrimitive).content)
        assertEquals("tombstone still carries plaintext key material", 28, tombstoneSeed.size)
        val pendingStore = store(KeystoreSessionCipher(alias))
        assertEquals(pending, pendingStore.load())
        expectRevocationPending {
            pendingStore.signEnrollment(userId, created.deviceId, created.publicKey, challenge)
        }

        pendingStore.completeForget(created.deviceId)
        assertFalse(identityFile.exists())
        assertFalse("AndroidKeyStore key survived completeForget", keyStoreContains(alias))
        val afterForget = store(KeystoreSessionCipher(alias))
        assertNull(afterForget.load())
    }

    private fun store(cipher: SessionCipher, userId: String = this.userId): EncryptedFileDeviceIdentityStore =
        EncryptedFileDeviceIdentityStore(
            rootDir = rootDir,
            server = server,
            userId = userId,
            cipher = cipher,
        )

    private fun singleIdentityFile(root: File): File =
        root.listFiles().orEmpty().single { it.name.endsWith(".json") }

    private fun keyStoreContains(alias: String): Boolean =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }.containsAlias(alias)

    private fun tamperEncryptedSeed(bytes: ByteArray): ByteArray {
        val record = json.parseToJsonElement(bytes.decodeToString()) as JsonObject
        val fields = record.toMutableMap()
        val encrypted = Base64.getDecoder()
            .decode((fields.getValue("encrypted_seed") as JsonPrimitive).content)
        encrypted[encrypted.lastIndex] = (encrypted[encrypted.lastIndex].toInt() xor 1).toByte()
        fields["encrypted_seed"] = JsonPrimitive(Base64.getEncoder().encodeToString(encrypted))
        return encodeJson(fields)
    }

    private fun rewriteJsonField(bytes: ByteArray, field: String, value: String): ByteArray {
        val record = json.parseToJsonElement(bytes.decodeToString()) as JsonObject
        val fields = record.toMutableMap()
        fields[field] = JsonPrimitive(value)
        return encodeJson(fields)
    }

    private fun encodeJson(fields: Map<String, JsonElement>): ByteArray =
        json.encodeToString(JsonElement.serializer(), JsonObject(fields)).encodeToByteArray()

    private suspend fun expectCorrupt(block: suspend () -> Unit) {
        try {
            block()
        } catch (_: DeviceIdentityCorruptException) {
            return
        }
        fail("expected DeviceIdentityCorruptException")
    }

    private suspend fun expectRevocationPending(block: suspend () -> Unit) {
        try {
            block()
        } catch (_: DeviceIdentityRevocationPendingException) {
            return
        }
        fail("expected DeviceIdentityRevocationPendingException")
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        val json = Json
    }
}
