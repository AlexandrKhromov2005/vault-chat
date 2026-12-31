package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.security.SecureRandom
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class PairDeliveryTakeTranscriptTest {
    @get:Rule val folder = TemporaryFolder()
    private val fields = PairDeliveryTakeFields(
        "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b1",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01", 3L, 7L,
    )
    private val owner = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val recipient = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val deployment = "00000000-0000-4000-8000-0000000000d1"
    private val family = "00000000-0000-4000-8000-0000000000f1"
    private val origin = ServerAddress.parse("https://vault.example", false)
    private val now = 1_700_000_000_000_000L
    private val challenge = PairDeliveryTakeChallenge(deployment, family, fields.roomId, owner, recipient,
        "929efdd379af6938e232f086e0efaac8b6c9c356a642e50b51e271aa709a316b", "22".repeat(32), now + 60_000_000L)

    private fun transcript(c: PairDeliveryTakeChallenge = challenge, f: PairDeliveryTakeFields = fields, o: ServerAddress = origin) =
        PairDeliveryTakeTranscript.build(f, owner, recipient, o, deployment, family, c, now)

    @Test fun exactCrossLanguageTakeProofHasNoPreselectedPackageOrBinding() {
        val tr = transcript()
        assertEquals(310, tr.outerStatement().size)
        assertEquals("e308e58ae9ff24f75920961ebc3ede9b1fb67868687c34910f5fef36a92982b8", DeviceIdentityCrypto.sha256Hex(tr.outerStatement()))
        assertTrue(tr.outerStatement().takeLast(96).all { it == 0.toByte() })
    }

    @Test fun rejectsWrongIdentityDeploymentFamilyDigestAndExpiredChallenge() {
        for (c in listOf(challenge.copy(deploymentId = fields.groupId), challenge.copy(familyId = deployment),
            challenge.copy(ownerUserId = recipient), challenge.copy(recipientUserId = owner),
            challenge.copy(roomId = fields.groupId), challenge.copy(intentDigest = "cc".repeat(32)),
            challenge.copy(nonce = "00".repeat(32)), challenge.copy(expiresAtMicros = now),
            challenge.copy(expiresAtMicros = now + 60_000_001L))) {
            assertThrows(TrustedPairInitiationException::class.java) { transcript(c) }
        }
        assertThrows(TrustedPairInitiationException::class.java) { transcript(f = fields.copy(ownerTrust = 0)) }
        assertThrows(TrustedPairInitiationException::class.java) { transcript(f = fields.copy(recipientDeviceId = fields.ownerDeviceId)) }
        assertThrows(TrustedPairInitiationException::class.java) { transcript().requireFresh(challenge.expiresAtMicros) }
    }

    @Test fun existingRegisteredOwnerSignsOnlyExactFreshProof(): Unit = runBlocking {
        val cipher = SyntheticJceCipher()
        val store = EncryptedFileDeviceIdentityStore(folder.newFolder(), origin.toString(), owner, cipher,
            random = object : SecureRandom() { override fun nextBytes(bytes: ByteArray) { bytes.fill(1) } },
            newDeviceId = { fields.ownerDeviceId })
        val local = store.create()
        val tr = transcript()
        suspend fun rejected(block: suspend () -> Unit) {
            try { block(); fail("unexpected TAKE signature") }
            catch (_: DeviceIdentityMismatchException) { }
        }
        rejected { store.signDeliveryTake(local, tr, {}, { now }) }
        val registered = store.markRegistered(local.deviceId, local.publicKey, "2026-12-18T12:00:00Z")
        val sig = store.signDeliveryTake(registered, tr, {}, { now })
        try {
            assertTrue(DeviceIdentityCrypto.verifyMessage(registered.publicKey, tr.outerStatement(), sig))
            assertFalse(DeviceIdentityCrypto.verifyMessage(registered.publicKey,
                transcript(challenge.copy(nonce = "23".repeat(32))).outerStatement(), sig))
        } finally { sig.fill(0) }
        rejected { store.signDeliveryTake(registered, transcript(o = ServerAddress.parse("https://other.example", false)), {}, { now }) }
        try {
            store.signDeliveryTake(registered, tr, {}, { challenge.expiresAtMicros })
            fail("expired proof was signed")
        } catch (_: TrustedPairInitiationException) { }
        var clockCalls = 0
        try {
            store.signDeliveryTake(registered, tr, {}, { if (++clockCalls == 1) now else challenge.expiresAtMicros })
            fail("proof expired under owner lock")
        } catch (_: TrustedPairInitiationException) { }
        var sessionCalls = 0
        try {
            store.signDeliveryTake(registered, tr, { if (++sessionCalls >= 3) throw DeviceIdentityUnauthenticatedException() }, { now })
            fail("proof returned after session loss")
        } catch (_: DeviceIdentityUnauthenticatedException) { }
        try {
            store.signDeliveryTake(registered, tr, { throw DeviceIdentityUnauthenticatedException() }, { now })
            fail("stale session was signed")
        } catch (_: DeviceIdentityUnauthenticatedException) { }
        store.beginForget()
        rejected { store.signDeliveryTake(registered, tr, {}, { now }) }
    }
}
