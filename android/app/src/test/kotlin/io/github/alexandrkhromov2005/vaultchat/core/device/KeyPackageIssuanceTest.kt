package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.*
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode

@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class KeyPackageIssuanceTest {
    private val dir = Files.createTempDirectory("vault-mls-issue").toFile()
    private val vector = Json.parseToJsonElement(File(requireNotNull(System.getProperty("vault.trust.vector"))).readText()).jsonObject
    private fun JsonObject.text(name: String) = getValue(name).jsonPrimitive.content
    private val account = vector.text("user_id")
    private val device = vector.text("old_device_id")
    private val server = "https://vault.example"
    private val session = SessionState.SignedIn(ServerAddress.parse(server, false), account, "alice")
    private val entry = vector.getValue("add_list").jsonObject.getValue("entries").jsonArray.first().jsonObject
    private fun state(version: Int = 1, revoked: Boolean = false): String =
        """{"user_id":"$account","version":$version,"entries":[${JsonObject(entry + ("revoked" to JsonPrimitive(revoked)))}],"challenge_tombstones":[]}"""
    private val identityCipher = SyntheticJceCipher()
    private val trustCipher = SyntheticJceCipher()
    private val wrappingCipher = SyntheticJceCipher()
    private var signedIn = true
    private val checkSession: () -> Unit = {
        if (!signedIn) throw DeviceIdentityUnauthenticatedException()
    }

    private fun identity() = EncryptedFileDeviceIdentityStore(
        File(dir, "identity"), server, account, identityCipher,
        random = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                vector.text("old_signing_key").hexToByteArray().copyInto(bytes)
            }
        },
        newDeviceId = { device },
    )
    private fun trustStore() = TrustStore(File(dir, "trust"), server, account, account, trustCipher, checkSession)
    private fun trust() = DeviceTrustManager(
        trustStore(),
        object : DeviceTrustApi {
            override fun isCurrentSession(session: SessionState.SignedIn) = signedIn && session === this@KeyPackageIssuanceTest.session
            override suspend fun get(session: SessionState.SignedIn, userId: String): DeviceTrustDto = error("unexpected network")
            override suspend fun publish(session: SessionState.SignedIn, request: DeviceTrustPublishRequest): DeviceTrustDto = error("unexpected network")
        },
        NativeTrust, IdentityTrustSigner(identity()), server, account,
    )
    private fun journal(deviceId: String = device) = KeyPackageJournal(
        File(dir, "journal"), KeyPackageJournalStorage.scopeId(server, account, deviceId), checkSession, Dispatchers.IO,
    )
    private fun wrapper(deviceId: String = device, db: File = journal(deviceId).databaseFile) =
        KeyPackageWrappingKeyStore(
            File(dir, "wrapping"), KeyPackageJournalStorage.scopeId(server, account, deviceId),
            db, wrappingCipher, checkSession,
        )
    private fun manager() = KeyPackageIssuanceManager(
        server, account, account, session, identity(), trust(),
        { id -> journal(id) }, { id, db -> wrapper(id, db) }, checkSession,
    )

    private suspend fun setup() {
        val store = identity()
        val local = store.create()
        store.markRegistered(local.deviceId, local.publicKey, "2026-12-18T12:00:00Z")
        trust().bootstrap(session, state())
    }
    private suspend fun reject(block: suspend () -> Unit) {
        try {
            block()
            fail("expected issuance rejection")
        } catch (_: Exception) {
            // Expected; the assertion throws AssertionError if the operation succeeds.
        }
    }
    @After fun cleanup() { dir.deleteRecursively() }

    @Test fun realNativeIssuePersistsBeforeReturnAndSurvivesReopening() = runBlocking {
        setup()
        val first = manager().issue()
        assertTrue(first.ref.matches(Regex("[0-9a-f]{64}")))
        assertArrayEquals(first.wire, journal().readPendingWire(first.ref, 1))
        val meta = Json.parseToJsonElement(trust().keyPackageMetadata(session, device, first.wire.toHexString())).jsonObject
        assertEquals(first.ref, meta.text("ref"))
        assertEquals("1", meta.text("trust_version"))
        assertEquals("false", meta.text("last_resort"))

        val keyFile = wrapper().file
        val encrypted = keyFile.readBytes()
        assertTrue(encrypted.size > KEY_PACKAGE_WRAPPING_KEY_BYTES)
        val rawKey = wrappingCipher.encryptInputSnapshots.single()
        assertFalse(encrypted.asList().windowed(rawKey.size).any { it == rawKey.asList() })
        assertTrue(wrappingCipher.lastEncryptInput!!.all { it == 0.toByte() })

        val second = manager().issue()
        assertNotEquals(first.ref, second.ref)
        assertArrayEquals(second.wire, journal().readPendingWire(second.ref, 1))
        assertArrayEquals(first.wire, journal().readPendingWire(first.ref, 1))
        assertArrayEquals(encrypted, keyFile.readBytes())
        assertEquals(1, wrappingCipher.encryptCalls)
        assertTrue(wrappingCipher.lastDecryptOutput!!.all { it == 0.toByte() })
    }

    @Test fun corruptWrappingFileNeverReplacedAndJournalPreserved() = runBlocking {
        setup()
        val first = manager().issue()
        val keyFile = wrapper().file
        val corrupted = keyFile.readBytes().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        keyFile.writeBytes(corrupted)
        reject { manager().issue() }
        assertArrayEquals(corrupted, keyFile.readBytes())
        assertArrayEquals(first.wire, journal().readPendingWire(first.ref, 1))
        assertEquals(1, wrappingCipher.encryptCalls)
    }

    @Test fun missingWrappingFileWithJournalNeverRegenerated() = runBlocking {
        setup()
        val first = manager().issue()
        assertTrue(wrapper().file.delete())
        reject { manager().issue() }
        assertFalse(wrapper().file.exists())
        assertArrayEquals(first.wire, journal().readPendingWire(first.ref, 1))
        assertEquals(1, wrappingCipher.encryptCalls)
    }

    @Test fun rejectsPendingOrRevokedTrustWithoutPublishing() = runBlocking {
        setup()
        val store = trustStore()
        val before = store.load()
        val pending = before.copy(pending = DeviceTrustPending(DeviceTrustOperation.ADD, 1uL, 2uL, state(2), "ab", "cd"))
        store.compareAndWrite(before, pending)
        reject { manager().issue() }
        assertFalse(journal().databaseFile.exists())
        val revoked = DeviceTrustSnapshot(DeviceTrustAccepted(state(2, true), 2uL), null)
        store.compareAndWrite(pending, revoked)
        reject { manager().issue() }
        assertFalse(journal().databaseFile.exists())
    }

    @Test fun rejectsLocalRevocationAndSessionLoss() = runBlocking {
        setup()
        signedIn = false
        reject { manager().issue() }
        assertFalse(journal().databaseFile.exists())
        signedIn = true
        identity().beginForget()
        reject { manager().issue() }
        assertFalse(journal().databaseFile.exists())
    }

    @Test fun mlsSignContentAcceptsOnlyExactCanonicalLabels() {
        fun signContent(label: String): ByteArray =
            byteArrayOf(label.length.toByte()) + label.encodeToByteArray() + byteArrayOf(1, 0x55)
        assertTrue(isValidMlsSignContent(signContent("MLS 1.0 LeafNodeTBS")))
        assertTrue(isValidMlsSignContent(signContent("MLS 1.0 KeyPackageTBS")))
        assertFalse(isValidMlsSignContent(signContent("MLS 1.0 LeafNodeTBS-extra")))
        assertFalse(isValidMlsSignContent(signContent("MLS 1.0 KeyPackageTBS-extra")))
        assertFalse(isValidMlsSignContent(signContent("MLS 1.0 FramedContentTBS")))
        val valid = signContent("MLS 1.0 LeafNodeTBS")
        assertFalse(isValidMlsSignContent(valid + 0.toByte()))
        assertFalse(isValidMlsSignContent(valid.dropLast(1).toByteArray()))
        assertFalse(isValidMlsSignContent(byteArrayOf(0x40, valid[0]) + valid.drop(1).toByteArray()))
    }

    @Test fun mlsPairSignContentUsesOperationSpecificExactLabels() {
        fun signContent(label: String): ByteArray =
            byteArrayOf(label.length.toByte()) + label.encodeToByteArray() + byteArrayOf(1, 0x55)
        assertTrue(isValidMlsPairCreateSignContent(signContent("MLS 1.0 LeafNodeTBS")))
        assertTrue(isValidMlsPairCreateSignContent(signContent("MLS 1.0 FramedContentTBS")))
        assertTrue(isValidMlsPairCreateSignContent(signContent("MLS 1.0 GroupInfoTBS")))
        assertFalse(isValidMlsPairCreateSignContent(signContent("MLS 1.0 KeyPackageTBS")))
        assertTrue(isValidMlsPairSendSignContent(signContent("MLS 1.0 FramedContentTBS")))
        assertFalse(isValidMlsPairSendSignContent(signContent("MLS 1.0 LeafNodeTBS")))
        assertFalse(isValidMlsPairSendSignContent(signContent("MLS 1.0 GroupInfoTBS")))
        assertFalse(isValidMlsPairSendSignContent(signContent("MLS 1.0 FramedContentTBS-extra")))
        assertFalse(isValidMlsPairSendSignContent(signContent("vault-device-link-v1")))
    }

    @Test fun mlsPairEnvelopeSignContentUsesCanonicalFramedContentLabelAnd18KiBCap() {
        fun mlsLength(value: Int): ByteArray = when {
            value < 64 -> byteArrayOf(value.toByte())
            value < 16_384 -> byteArrayOf(
                (0x40 or (value ushr 8)).toByte(),
                value.toByte(),
            )
            else -> byteArrayOf(
                (0x80 or (value ushr 24)).toByte(),
                (value ushr 16).toByte(),
                (value ushr 8).toByte(),
                value.toByte(),
            )
        }
        fun signContent(label: String, contentSize: Int): ByteArray {
            val labelBytes = label.encodeToByteArray()
            return mlsLength(labelBytes.size) + labelBytes +
                mlsLength(contentSize) + ByteArray(contentSize) { 0x55 }
        }
        val label = "MLS 1.0 FramedContentTBS"
        val header16 = 1 + label.length + 2
        val at16K = signContent(label, 16 * 1024 - header16)
        assertEquals(16 * 1024, at16K.size)
        assertTrue(isValidMlsPairSendSignContent(at16K))
        assertTrue(isValidMlsPairEnvelopeSignContent(at16K))
        val above16K = signContent(label, 16 * 1024 - header16 + 1)
        assertEquals(16 * 1024 + 1, above16K.size)
        assertFalse(isValidMlsPairSendSignContent(above16K))
        assertTrue(isValidMlsPairEnvelopeSignContent(above16K))

        val header18 = 1 + label.length + 4
        val at18K = signContent(label, 18 * 1024 - header18)
        assertEquals(18 * 1024, at18K.size)
        assertTrue(isValidMlsPairEnvelopeSignContent(at18K))
        assertFalse(isValidMlsPairSendSignContent(at18K))
        val above18K = signContent(label, 18 * 1024 - header18 + 1)
        assertEquals(18 * 1024 + 1, above18K.size)
        assertFalse(isValidMlsPairEnvelopeSignContent(above18K))

        val content16K = signContent(label, 16 * 1024)
        assertEquals(1 + label.length + 4 + 16 * 1024, content16K.size)
        assertTrue(isValidMlsPairEnvelopeSignContent(content16K))
        assertFalse(isValidMlsPairSendSignContent(content16K))

        assertFalse(isValidMlsPairEnvelopeSignContent(signContent("MLS 1.0 KeyPackageTBS", 16)))
        assertFalse(isValidMlsPairEnvelopeSignContent(signContent("MLS 1.0 FramedContentTBS-extra", 16)))
        assertFalse(isValidMlsPairEnvelopeSignContent(signContent("vault-device-link-v1", 16)))

        val labelBytes = label.encodeToByteArray()
        val nonCanonicalLabel = byteArrayOf(0x40, labelBytes.size.toByte()) + labelBytes +
            mlsLength(16) + ByteArray(16) { 0x55 }
        assertFalse(isValidMlsPairEnvelopeSignContent(nonCanonicalLabel))
        val nonCanonicalContent = mlsLength(labelBytes.size) + labelBytes +
            byteArrayOf(0x40, 16) + ByteArray(16) { 0x55 }
        assertFalse(isValidMlsPairEnvelopeSignContent(nonCanonicalContent))
    }
}
