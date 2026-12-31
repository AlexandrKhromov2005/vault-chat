package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.security.SecureRandom
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class PairDeliveryReadTranscriptTest {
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
    private val challenge = PairDeliveryReadChallenge(deployment, family, scope.roomId, scope.ownerUserId, scope.recipientUserId,
        "6260fe5d4086d490b5e7fb5c72b155a688657622fa28916bf9972ab45aa2d82d", "22".repeat(32), now + 60_000_000L)
    private val receipt = PairDeliveryPublishReceipt(scope.binding, "7496cab59cd9edf15c09a29239a08d50c0d991e55d560f34a8319aeb63beb0ab", now, expires)
    private fun transcript(c: PairDeliveryReadChallenge = challenge, s: PairDeliveryManifestScope = scope, o: ServerAddress = origin,
        p: PairDeliveryPublishReceipt = receipt) = PairDeliveryReadTranscript.build(s,p,o,deployment,family,c,now)

    @Test fun exactReadProofAndManifest() {
        val tr = transcript()
        assertEquals(310, tr.outerStatement().size)
        assertEquals("77ade9c67a32bf6f64f858010e80e41bba684c90d5b440c3656f06a5fb284ff2", DeviceIdentityCrypto.sha256Hex(tr.outerStatement()))
        val seed = ByteArray(32) { 1 }
        val key = DeviceIdentityCrypto.derivePublicKey(seed)
        val signature = DeviceIdentityCrypto.signMessage(PairDeliveryManifest.statement(scope, commit, welcome, tree), seed)
        seed.fill(0)
        val read = PairDeliveryReadManifest(scope,receipt.manifestDigest,commit,welcome,tree,signature)
        val verified = tr.verifyManifest(read,now,expires,key,now)
        try { assertArrayEquals(welcome,verified.welcome);assertArrayEquals(tree,verified.tree) } finally { verified.wipe() }
        for (invalid in listOf(read.copy(scope=scope.copy(keyPackageWireDigest="ef".repeat(32))), read.copy(commit=tree),read.copy(ownerSignature=ByteArray(64)))) {
            assertThrows(TrustedPairJoinException::class.java) { tr.verifyManifest(invalid,now,expires,key,now) }
        }
        assertThrows(TrustedPairJoinException::class.java) { tr.verifyManifest(read,now,expires-1,key,now) }
        assertThrows(TrustedPairJoinException::class.java) { tr.verifyManifest(read,now,expires,key,expires) }
    }

    @Test fun exactRecipientScopeOriginFamilyAndFreshnessRequired() {
        for (c in listOf(challenge.copy(deploymentId=family),challenge.copy(familyId=deployment),challenge.copy(roomId=scope.groupId),
            challenge.copy(recipientUserId=scope.ownerUserId),challenge.copy(intentDigest="aa".repeat(32)),challenge.copy(nonce="00".repeat(32)),
            challenge.copy(expiresAtMicros=now))) {
            assertThrows(TrustedPairJoinException::class.java) { transcript(c) }
        }
        assertThrows(TrustedPairJoinException::class.java) { transcript(p=receipt.copy(expiresAtMicros=now)) }
        assertThrows(TrustedPairJoinException::class.java) { transcript(p=receipt.copy(manifestDigest="aa".repeat(32))) }
        assertThrows(TrustedPairJoinException::class.java) { transcript(s=scope.copy(reference="aa".repeat(32))) }
    }

    @Test fun onlyCurrentRegisteredRecipientSignsExactFreshRead(): Unit = runBlocking {
        val store = EncryptedFileDeviceIdentityStore(folder.newFolder(), origin.toString(), scope.recipientUserId, SyntheticJceCipher(),
            random = object : SecureRandom() { override fun nextBytes(bytes: ByteArray) { bytes.fill(1) } },
            newDeviceId = { scope.recipientDeviceId })
        val local = store.create(); val tr = transcript()
        suspend fun rejected(block: suspend () -> Unit) {
            try { block();fail("unexpected READ proof") } catch (_: DeviceIdentityMismatchException) { }
        }
        rejected { store.signDeliveryRead(local,tr,{},{now}) }
        val registered = store.markRegistered(local.deviceId,local.publicKey,"2026-12-18T12:00:00Z")
        val sig = store.signDeliveryRead(registered,tr,{},{now})
        try {
            assertTrue(DeviceIdentityCrypto.verifyMessage(registered.publicKey,tr.outerStatement(),sig))
            assertFalse(DeviceIdentityCrypto.verifyMessage(registered.publicKey,transcript(challenge.copy(nonce="23".repeat(32))).outerStatement(),sig))
        } finally { sig.fill(0) }
        rejected { store.signDeliveryRead(registered,transcript(o=ServerAddress.parse("https://other.example",false)),{},{now}) }
        var clockCalls=0
        try {
            store.signDeliveryRead(registered,tr,{},{if (++clockCalls <= 2) now else challenge.expiresAtMicros})
            fail("expired proof")
        } catch (_: TrustedPairJoinException) { }
        store.beginForget()
        rejected { store.signDeliveryRead(registered,tr,{},{now}) }
    }
}
