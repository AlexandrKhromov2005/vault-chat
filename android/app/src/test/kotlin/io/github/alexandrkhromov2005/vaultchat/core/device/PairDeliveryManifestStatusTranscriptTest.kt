package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.security.SecureRandom
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class PairDeliveryManifestStatusTranscriptTest {
    @get:Rule val folder = TemporaryFolder()
    private val scope = PairDeliveryManifestScope("11".repeat(32), "00000000-0000-4000-8000-0000000000a1",
        "00000000-0000-4000-8000-0000000000b1", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01", 3L, 7L, "ab".repeat(32), "cd".repeat(32))
    private val origin = ServerAddress.parse("https://vault.example", false)
    private val deployment = "00000000-0000-4000-8000-0000000000d1"
    private val family = "00000000-0000-4000-8000-0000000000f1"
    private val now = 1_700_000_000_000_000L
    private val expires = now + 90_000_000L
    private val challenge = PairDeliveryManifestStatusChallenge(deployment, family, scope.roomId, scope.ownerUserId, scope.recipientUserId,
        "9e751cf4b6c15ba2df52ee14bab28bdfc27a8f2e835fb240d6363b2b29110fe6", "22".repeat(32), now + 60_000_000L)
    private val receipt = PairDeliveryPublishReceipt(scope.binding, "7496cab59cd9edf15c09a29239a08d50c0d991e55d560f34a8319aeb63beb0ab", now, expires)
    private val fields = PairDeliveryAckFields(scope.roomId, scope.groupId, scope.ownerDeviceId, scope.recipientDeviceId,
        scope.ownerTrust, scope.recipientTrust, scope.binding, scope.reference, receipt.manifestDigest)
    private fun transcript(c: PairDeliveryManifestStatusChallenge = challenge, s: PairDeliveryManifestScope = scope,
        o: ServerAddress = origin, p: PairDeliveryPublishReceipt = receipt) =
        PairDeliveryManifestStatusTranscript.build(s,p,o,deployment,family,c,now)
    private fun peer(key: ByteArray, version: ULong = 7uL, revoked: Boolean = false) =
        DeviceTrustAccepted("""{"user_id":"${scope.recipientUserId}","version":$version,"entries":[{"device_id":"${scope.recipientDeviceId}","public_key":"${key.toHexString()}","revoked":$revoked}]}""", version)

    @Test fun exactOwnerStatusVectorAndChallengeBinding() {
        val tr = transcript()
        assertEquals(310, tr.outerStatement().size)
        assertEquals("3c3b4ad86ea9e70356ad9cf27d78628805617e10a5e0075c9d015786c9c8ea55",
            DeviceIdentityCrypto.sha256Hex(tr.outerStatement()))
        for (c in listOf(challenge.copy(deploymentId=family),challenge.copy(familyId=deployment),challenge.copy(roomId=scope.groupId),
            challenge.copy(ownerUserId=scope.recipientUserId),challenge.copy(recipientUserId=scope.ownerUserId),
            challenge.copy(intentDigest="6260fe5d4086d490b5e7fb5c72b155a688657622fa28916bf9972ab45aa2d82d"),
            challenge.copy(nonce="00".repeat(32)),challenge.copy(expiresAtMicros=now))) {
            assertThrows(TrustedPairJoinException::class.java) { transcript(c) }
        }
        assertThrows(TrustedPairJoinException::class.java) { transcript(s=scope.copy(reference="aa".repeat(32))) }
        assertThrows(TrustedPairJoinException::class.java) { transcript(p=receipt.copy(expiresAtMicros=now)) }
        assertThrows(TrustedPairJoinException::class.java) { transcript(p=receipt.copy(manifestDigest="aa".repeat(32))) }
    }

    @Test fun snapshotRequiresExactCurrentPeerSignatureAndKnownPublication() {
        val tr = transcript()
        val seed = ByteArray(32) { 2 }
        val key = DeviceIdentityCrypto.derivePublicKey(seed)
        val statement = PairDeliveryAckTranscript.stableStatement(fields,scope.ownerUserId,scope.recipientUserId)
        val sig = DeviceIdentityCrypto.signMessage(statement,seed)
        seed.fill(0)
        val ack = PairDeliveryAckReceipt(scope.binding,receipt.manifestDigest,DeviceIdentityCrypto.sha256Hex(statement),
            sig.toHexString(),now+1L,expires)
        statement.fill(0);sig.fill(0)
        val published = PairDeliveryManifestObservation(fields,scope.ownerUserId,scope.recipientUserId,1L,
            PairManifestObservationPhase.PUBLISHED,now,now+2L,expires,null)
        tr.verifyObservation(published,peer(key),now+3L)
        val acknowledged = published.copy(phase=PairManifestObservationPhase.ACKNOWLEDGED,ack=ack)
        tr.verifyObservation(acknowledged,peer(key),now+3L)
        for (bad in listOf(published.copy(ack=ack),acknowledged.copy(ack=null),
            acknowledged.copy(ownerUserId=scope.recipientUserId),acknowledged.copy(fields=fields.copy(reference="aa".repeat(32))),
            acknowledged.copy(epoch=2L),acknowledged.copy(publishedAtMicros=now-1L),acknowledged.copy(expiresAtMicros=expires-1L),
            acknowledged.copy(observedAtMicros=now-1L),acknowledged.copy(observedAtMicros=now+4L),
            acknowledged.copy(ack=ack.copy(acknowledgedAtMicros=now+3L)),acknowledged.copy(ack=ack.copy(expiresAtMicros=expires-1L)),
            acknowledged.copy(ack=ack.copy(ackDigest="aa".repeat(32))),acknowledged.copy(ack=ack.copy(recipientSignature="00".repeat(64))))) {
            assertThrows(TrustedPairJoinException::class.java) { tr.verifyObservation(bad,peer(key),now+3L) }
        }
        val foreignSeed=ByteArray(32){3}
        val foreign=DeviceIdentityCrypto.derivePublicKey(foreignSeed)
        foreignSeed.fill(0)
        for (bad in listOf(peer(foreign),peer(key,8uL),peer(key,revoked=true))) {
            assertThrows(TrustedPairJoinException::class.java) { tr.verifyObservation(acknowledged,bad,now+3L) }
        }
        assertThrows(TrustedPairJoinException::class.java) { tr.verifyObservation(acknowledged,peer(key),expires) }
    }

    @Test fun onlyCurrentRegisteredOwnerSignsExactFreshStatus(): Unit = runBlocking {
        val cipher = SyntheticJceCipher()
        val store = EncryptedFileDeviceIdentityStore(folder.newFolder(),origin.toString(),scope.ownerUserId,cipher,
            random=object : SecureRandom(){override fun nextBytes(bytes:ByteArray){bytes.fill(1)}},newDeviceId={scope.ownerDeviceId})
        val local=store.create();val tr=transcript()
        suspend fun mismatch(block:suspend ()->Unit){
            try {block();fail("unexpected owner proof")} catch (_:DeviceIdentityMismatchException) {}
        }
        mismatch { store.signDeliveryManifestStatus(local,tr,{},{now}) }
        val registered=store.markRegistered(local.deviceId,local.publicKey,"2026-12-18T12:00:00Z")
        val sig=store.signDeliveryManifestStatus(registered,tr,{},{now})
        try {
            assertTrue(DeviceIdentityCrypto.verifyMessage(registered.publicKey,tr.outerStatement(),sig))
            assertFalse(DeviceIdentityCrypto.verifyMessage(registered.publicKey,transcript(challenge.copy(nonce="23".repeat(32))).outerStatement(),sig))
        } finally {sig.fill(0)}
        mismatch { store.signDeliveryManifestStatus(registered,transcript(o=ServerAddress.parse("https://other.example",false)),{},{now}) }
        var clocks=0
        try {
            store.signDeliveryManifestStatus(registered,tr,{},{if(++clocks<=2)now else challenge.expiresAtMicros})
            fail("expired proof")
        } catch (_:TrustedPairJoinException) {}
        store.beginForget()
        mismatch { store.signDeliveryManifestStatus(registered,tr,{},{now}) }
    }

    @Test fun missingSyntheticAliasCannotSignOrRekey(): Unit = runBlocking {
        val cipher = SyntheticJceCipher()
        val store = EncryptedFileDeviceIdentityStore(folder.newFolder(),origin.toString(),scope.ownerUserId,cipher,
            random=object : SecureRandom(){override fun nextBytes(bytes:ByteArray){bytes.fill(1)}},newDeviceId={scope.ownerDeviceId})
        val local=store.create()
        val registered=store.markRegistered(local.deviceId,local.publicKey,"2026-12-18T12:00:00Z")
        val before=store.identityFile.readBytes()
        val encryptCalls=cipher.encryptCalls
        try {
            try {
                store.signDeliveryManifestStatus(registered,transcript(),{throw IllegalStateException("session changed")},{now})
                fail("stale session signed")
            } catch (_:IllegalStateException) {}
            cipher.destroyKey()
            try {
                store.signDeliveryManifestStatus(registered,transcript(),{},{now})
                fail("missing key signed")
            } catch (_:DeviceIdentityCorruptException) {}
            assertEquals(encryptCalls,cipher.encryptCalls)
            assertTrue(cipher.destroyed)
            assertArrayEquals(before,store.identityFile.readBytes())
        } finally {before.fill(0)}
    }
}
