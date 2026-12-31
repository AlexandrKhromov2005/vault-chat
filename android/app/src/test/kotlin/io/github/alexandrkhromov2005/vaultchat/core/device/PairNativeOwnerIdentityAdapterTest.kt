package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.io.File
import java.io.RandomAccessFile
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import uniffi.vault_e2ee.PairJournalOwnerDelivery
import uniffi.vault_e2ee.keyPackageMetadata

/** Native signer invocation only. Actual native KP, strict parsed synthetic
 * TAKE wire and independently pinned fixture context, not a real Auth/PG
 * response; the live combined fixture remains separate until owner storage. */
@RunWith(SharedNativeRobolectricTestRunner::class)
class PairNativeOwnerIdentityAdapterTest {
    @get:Rule val folder = TemporaryFolder()
    private val origin = ServerAddress.parse("https://vault.example", false)
    private val owner = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val recipient = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val deployment = "00000000-0000-4000-8000-0000000000d1"
    private val family = "00000000-0000-4000-8000-0000000000f1"
    private val fields = PairDeliveryTakeFields(
        "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b1",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01", 3, 7,
    )
    private val clock = { Instant.now().let { it.epochSecond * 1_000_000L + it.nano / 1_000 } }

    private fun store(root: File, user: String, device: String, seed: Byte, cipher: SyntheticHistoricalReceiptCipher) =
        EncryptedFileDeviceIdentityStore(root, origin.toString(), user, cipher,
            random = object : SecureRandom() { override fun nextBytes(bytes: ByteArray) { bytes.fill(seed) } },
            newDeviceId = { device })

    private fun accepted(identity: DeviceIdentityMetadata, version: ULong) = DeviceTrustAccepted(
        """{"user_id":"${identity.userId}","version":$version,"entries":[{"device_id":"${identity.deviceId}","public_key":"${identity.publicKey.toHexString()}","revoked":false}],"challenge_tombstones":[]}""",
        version,
    )

    @Test fun exactNativeSignerAndPreparedOwnerSealNoArtifactsReleased(): Unit = runBlocking {
        val ownerCipher = SyntheticHistoricalReceiptCipher()
        val peerCipher = SyntheticHistoricalReceiptCipher()
        val pairCipher = SyntheticHistoricalReceiptCipher()
        val identity = store(folder.newFolder(), owner, fields.ownerDeviceId, 1, ownerCipher)
        val peer = store(folder.newFolder(), recipient, fields.recipientDeviceId, 2, peerCipher)
        val local = identity.create()
        val registered = identity.markRegistered(local.deviceId, local.publicKey, "2026-12-18T12:00:00Z")
        val peerLocal = peer.create()
        val peerRegistered = peer.markRegistered(peerLocal.deviceId, peerLocal.publicKey, "2026-12-18T12:00:00Z")
        val own = accepted(registered, 3uL)
        val other = accepted(peerRegistered, 7uL)
        val pairStore = PairStateWrappingKeyStore(folder.newFolder(), folder.newFolder(), origin.toString(),
            owner, fields.ownerDeviceId, recipient, fields.recipientDeviceId, fields.roomId, fields.groupId, pairCipher)
        val kpKey = ByteArray(32) { 0x31 }
        val kpScope = ByteArray(32) { 0x32 }
        val issued = try { peer.issueMlsKeyPackage(peerRegistered, other.stateJson, kpScope, kpKey) }
            finally { kpKey.fill(0); kpScope.fill(0) }
        try {
            val now = clock()
            val challenge = PairDeliveryTakeChallenge(deployment, family, fields.roomId, owner, recipient,
                "929efdd379af6938e232f086e0efaac8b6c9c356a642e50b51e271aa709a316b",
                "22".repeat(32), now + 60_000_000L)
            val transcript = PairDeliveryTakeTranscript.build(fields, owner, recipient, origin, deployment, family, challenge, now)
            val proof = identity.signDeliveryTake(registered, transcript, {}, clock)
            try { assertTrue(DeviceIdentityCrypto.verifyMessage(registered.publicKey, transcript.outerStatement(), proof)) }
            finally { proof.fill(0) }
            val metadata = Json.parseToJsonElement(keyPackageMetadata(other.stateJson, recipient, fields.recipientDeviceId,
                issued.wire.toHexString(), (now / 1_000_000L).toULong())).jsonObject
            fun m(name: String) = metadata.getValue(name).jsonPrimitive.content
            assertEquals(issued.reference, m("ref"))
            fun b64(value: ByteArray) = Base64.getEncoder().encodeToString(value)
            val wireDigest = DeviceIdentityCrypto.sha256Hex(issued.wire)
            val response = """{"result":{"binding":"${b64(ByteArray(32){0x41})}","reference":"${b64(issued.reference.hexToByteArray())}","wire_digest":"${b64(wireDigest.hexToByteArray())}","room_id":"${fields.roomId}","group_id":"${fields.groupId}","peer_user_id":"$recipient","peer_device_id":"${fields.recipientDeviceId}","trust_version":"7","wire":"${b64(issued.wire)}","not_before_unix_micros":"${m("not_before").toLong()*1_000_000L}","not_after_unix_micros":"${m("not_after").toLong()*1_000_000L}","bound_at_unix_micros":"$now","expires_at_unix_micros":"${now+300_000_000L}"}}"""
            val selected = response.toResponseBody("application/json".toMediaType()).use {
                NativePairTakeWire.take(it, fields, recipient, clock())
            }
            try {
                assertEquals(issued.reference, selected.reference)
                assertEquals(wireDigest, selected.wireDigest)
                val delivery = PairJournalOwnerDelivery(selected.binding, selected.roomId, selected.groupId,
                    owner, fields.ownerDeviceId, selected.peerUserId, selected.peerDeviceId, 3uL, 7uL,
                    selected.reference, selected.wireDigest)
                val before = identity.identityFile.readBytes()
                val keysBefore = ownerCipher.ordinaryEncryptCalls
                val lock = PairStateOwnerLock(pairStore)
                lock.withJournalKeys { stateKey, _, _ ->
                    fun verify(d: PairJournalOwnerDelivery = delivery, dep: String = deployment, fam: String = family,
                        id: DeviceIdentityMetadata = registered, trust: DeviceTrustAccepted = own,
                        key: ByteArray = stateKey, check: () -> Unit = {}, time: () -> Long = clock): String =
                        identity.verifyFreshOwnerJournalCandidate(id, trust, other, transcript, dep, fam, d, selected.wire,
                            selected.boundAtMicros, selected.expiresAtMicros, pairStore, key, check, time)

                    assertThrows(DeviceIdentityMismatchException::class.java) { verify(fam = deployment) }
                    assertThrows(DeviceIdentityMismatchException::class.java) { verify(dep = family) }
                    assertThrows(DeviceIdentityMismatchException::class.java) { verify(id = local) }
                    assertThrows(DeviceIdentityMismatchException::class.java) { verify(trust = own.copy(version = 4uL)) }
                    assertThrows(DeviceIdentityMismatchException::class.java) { verify(d = delivery.copy(groupId = fields.roomId)) }
                    assertThrows(TrustedPairInitiationException::class.java) { verify(key = ByteArray(32)) }
                    assertThrows(TrustedPairInitiationException::class.java) { verify(time = { challenge.expiresAtMicros }) }
                    assertThrows(DeviceIdentityUnauthenticatedException::class.java) { verify(check = { throw DeviceIdentityUnauthenticatedException() }) }
                    // Receipt scope is synthetically verified; native independently
                    // rejects a structurally valid but wrong KP reference.
                    assertThrows(TrustedPairInitiationException::class.java) { verify(d = delivery.copy(reference = "ab".repeat(32))) }
                    RandomAccessFile(identity.lockFile, "rw").use { file ->
                        file.channel.lock().use {
                            assertThrows(DeviceIdentityStorageException::class.java) { verify() }
                        }
                    }
                    var gateCalls = 0
                    val witness = verify(check = {
                        // Second gate executes with identity process and file
                        // locks held; reentrant access must not wait or sign.
                        if (++gateCalls == 2) {
                            assertThrows(DeviceIdentityStorageException::class.java) { verify() }
                        }
                    })
                    assertTrue(gateCalls > 2)
                    assertEquals(64, witness.length)
                    assertTrue(witness.any { it != '0' } && witness.all { it in '0'..'9' || it in 'a'..'f' })
                    assertFalse(pairStore.journalDatabaseFile.exists())
                    assertArrayEquals(before, identity.identityFile.readBytes())
                    assertEquals(keysBefore, ownerCipher.ordinaryEncryptCalls)
                    // Missing identity alias must not recreate it or leave a
                    // candidate, despite an existing registered metadata file.
                    ownerCipher.destroyKey()
                    assertThrows(DeviceIdentityCorruptException::class.java) { verify() }
                    assertFalse(ownerCipher.hasKey)
                    assertEquals(keysBefore, ownerCipher.ordinaryEncryptCalls)
                    assertArrayEquals(before, identity.identityFile.readBytes())
                }
                assertEquals(3, pairCipher.ordinaryEncryptCalls)
                pairCipher.destroyKey()
                try {
                    lock.withJournalKeys { _, _, _ -> fail("missing pair alias loaded") }
                    fail("missing pair alias regenerated")
                } catch (_: PairStateOwnerLockException) { }
                assertFalse(pairCipher.hasKey)
                assertEquals(3, pairCipher.ordinaryEncryptCalls)
                assertFalse(pairStore.journalDatabaseFile.exists())
            } finally { selected.wire.fill(0) }
        } finally { issued.wire.fill(0); issued.sealed.fill(0) }
    }
}
