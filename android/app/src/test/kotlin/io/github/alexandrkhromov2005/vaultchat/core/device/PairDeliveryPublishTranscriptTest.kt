package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.security.SecureRandom
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class PairDeliveryPublishTranscriptTest {
    @get:Rule val folder = TemporaryFolder()
    private val scope = PairDeliveryManifestScope("11".repeat(32), "00000000-0000-4000-8000-0000000000a1",
        "00000000-0000-4000-8000-0000000000b1", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01", 3L, 7L, "ab".repeat(32), "cd".repeat(32))
    // Shared independent synthetic vector, not real MLS wire.
    private val commit = "synthetic commit NOT MLS wire".encodeToByteArray()
    private val welcome = "synthetic welcome NOT MLS wire".encodeToByteArray()
    private val tree = "synthetic tree NOT MLS wire".encodeToByteArray()
    private val origin = ServerAddress.parse("https://vault.example", false)
    private val deployment = "00000000-0000-4000-8000-0000000000d1"
    private val family = "00000000-0000-4000-8000-0000000000f1"
    private val now = 1_700_000_000_000_000L
    private val expires = now + 90_000_000L
    private val challenge = PairDeliveryPublishChallenge(deployment, family, scope.roomId, scope.ownerUserId, scope.recipientUserId,
        "3c3d5f8900364c26220f86265debe101110f392216d0ddf6b58a9df7d56f61ef", "22".repeat(32), now + 60_000_000L)
    private fun transcript(c: PairDeliveryPublishChallenge = challenge, s: PairDeliveryManifestScope = scope, o: ServerAddress = origin,
        a: ByteArray = commit, e: Long = expires) = PairDeliveryPublishTranscript.build(s, a, welcome, tree, o, deployment, family, e, c, now)

    @Test fun exactArtifactManifestAndFreshOuterProofCrossLanguageVectors() {
        val tr = transcript()
        assertEquals(356, tr.stableStatement().size)
        assertEquals("7496cab59cd9edf15c09a29239a08d50c0d991e55d560f34a8319aeb63beb0ab", tr.manifestDigest)
        assertEquals(310, tr.outerStatement().size)
        assertEquals("a5f1f03134e03d9206cbd282b106300f85a4a5e39a964e64ee7f30405b821a4c", DeviceIdentityCrypto.sha256Hex(tr.outerStatement()))
        tr.requireExactArtifacts(commit, welcome, tree)
        assertThrows(TrustedPairInitiationException::class.java) { tr.requireExactArtifacts(tree, welcome, commit) }
        val receipt = PairDeliveryPublishReceipt(scope.binding, tr.manifestDigest, now, expires)
        tr.verifyReceipt(receipt, now)
        assertThrows(TrustedPairInitiationException::class.java) { tr.verifyReceipt(receipt.copy(manifestDigest = "aa".repeat(32)), now) }
        assertThrows(TrustedPairInitiationException::class.java) { tr.verifyReceipt(receipt.copy(expiresAtMicros = expires - 1), now) }
    }

    @Test fun rejectsWrongArtifactScopeDeploymentFamilyAndExpiredChallenge() {
        for (c in listOf(challenge.copy(deploymentId = family), challenge.copy(familyId = deployment), challenge.copy(roomId = scope.groupId),
            challenge.copy(ownerUserId = scope.recipientUserId), challenge.copy(recipientUserId = scope.ownerUserId), challenge.copy(intentDigest = "cc".repeat(32)),
            challenge.copy(nonce = "00".repeat(32)), challenge.copy(expiresAtMicros = now), challenge.copy(expiresAtMicros = now + 60_000_001L))) {
            assertThrows(TrustedPairInitiationException::class.java) { transcript(c) }
        }
        assertThrows(TrustedPairInitiationException::class.java) { transcript(s = scope.copy(reference = "aa".repeat(32))) }
        assertThrows(TrustedPairInitiationException::class.java) { transcript(a = byteArrayOf(1)) }
        assertThrows(TrustedPairInitiationException::class.java) { transcript(e = now + 59_999_999L) }
        assertThrows(TrustedPairInitiationException::class.java) { transcript().requireFresh(challenge.expiresAtMicros) }
    }

    @Test fun existingRegisteredOwnerSignsExactStableManifestAndFreshProof(): Unit = runBlocking {
        val cipher = SyntheticJceCipher()
        val store = EncryptedFileDeviceIdentityStore(folder.newFolder(), origin.toString(), scope.ownerUserId, cipher,
            random = object : SecureRandom() { override fun nextBytes(bytes: ByteArray) { bytes.fill(1) } },
            newDeviceId = { scope.ownerDeviceId })
        val local = store.create(); val tr = transcript()
        suspend fun rejected(block: suspend () -> Unit) {
            try { block(); fail("unexpected PUBLISH signature") } catch (_: DeviceIdentityMismatchException) { }
        }
        rejected { store.signDeliveryPublish(local, tr, {}, { now }) }
        val registered = store.markRegistered(local.deviceId, local.publicKey, "2026-12-18T12:00:00Z")
        val sig = store.signDeliveryPublish(registered, tr, {}, { now })
        try {
            assertTrue(DeviceIdentityCrypto.verifyMessage(registered.publicKey, tr.stableStatement(), sig.stable))
            assertTrue(DeviceIdentityCrypto.verifyMessage(registered.publicKey, tr.outerStatement(), sig.outer))
            assertFalse(DeviceIdentityCrypto.verifyMessage(registered.publicKey, tr.stableStatement(), sig.outer))
            assertFalse(DeviceIdentityCrypto.verifyMessage(registered.publicKey, transcript(challenge.copy(nonce = "23".repeat(32))).outerStatement(), sig.outer))
        } finally { sig.wipe() }
        rejected { store.signDeliveryPublish(registered, transcript(o = ServerAddress.parse("https://other.example", false)), {}, { now }) }
        var clockCalls = 0
        try {
            store.signDeliveryPublish(registered, tr, {}, { if (++clockCalls <= 2) now else challenge.expiresAtMicros })
            fail("expired after stable signature")
        } catch (_: TrustedPairInitiationException) { }
        var sessionCalls = 0
        try {
            store.signDeliveryPublish(registered, tr, { if (++sessionCalls >= 3) throw DeviceIdentityUnauthenticatedException() }, { now })
            fail("session lost after stable signature")
        } catch (_: DeviceIdentityUnauthenticatedException) { }
        store.beginForget()
        rejected { store.signDeliveryPublish(registered, tr, {}, { now }) }
    }
}
