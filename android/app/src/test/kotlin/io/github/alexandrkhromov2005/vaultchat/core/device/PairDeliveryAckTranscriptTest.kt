package io.github.alexandrkhromov2005.vaultchat.core.device

import org.junit.Assert.*
import org.junit.Test

class PairDeliveryAckTranscriptTest {
    private val fields = PairDeliveryAckFields(
        "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b1",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01",
        3L, 7L, "11".repeat(32), "ab".repeat(32),
        "7496cab59cd9edf15c09a29239a08d50c0d991e55d560f34a8319aeb63beb0ab",
    )
    private val owner = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val recipient = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val deployment = "00000000-0000-4000-8000-0000000000d1"
    private val now = 1_700_000_000_000_000L
    private val challenge = PairDeliveryAckChallenge(
        deployment, "00000000-0000-4000-8000-0000000000f1", fields.roomId, owner, recipient,
        "fb340d2fdf80971ac26c2e3a83b5fb1426ed7b37a9e9ba1a30597932ce7f2ab3",
        "22".repeat(32), now + 60_000_000L,
    )

    @Test fun exactCrossLanguageAckAndOuterProofVectors() {
        val tr = PairDeliveryAckTranscript.build(fields, owner, recipient, challenge, deployment, now)
        assertEquals(252, tr.stableStatement().size)
        assertEquals("cb0b33e234acee133cd0b25e251b39653ffcc51dcfc4801fdda8f3708083f61f", DeviceIdentityCrypto.sha256Hex(tr.stableStatement()))
        assertEquals(310, tr.outerStatement().size)
        assertEquals("91ead051be13e8ea3daeb4fe73449a5224b3b3a4ef305a7de158b18aaef49617", DeviceIdentityCrypto.sha256Hex(tr.outerStatement()))
        val key = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394".hexToByteArray()
        val signature = (
            "b1f113938c79107e22671b39266bcf2156dc2423ac03c28aa35a024fcff0388d99a" +
                "2657eb0e887a25d44957c8652264bebb18b074f15dc3a6d6ee635185d0a02"
            ).hexToByteArray()
        assertTrue(DeviceIdentityCrypto.verifyMessage(key, tr.stableStatement(), signature))
        val receipt = PairDeliveryAckReceipt(
            fields.binding, fields.manifestDigest, DeviceIdentityCrypto.sha256Hex(tr.stableStatement()),
            signature.toHexString(), now - 1L, now + 1_000_000L,
        )
        tr.verifyReceipt(receipt, signature.toHexString(), now)
        try {
            tr.verifyReceipt(receipt.copy(ackDigest = "ab".repeat(32)), signature.toHexString(), now)
            fail("wrong ACK receipt accepted")
        } catch (_: TrustedPairJoinException) {
            // expected
        }
    }

    @Test fun rejectsWrongDeploymentContextDigestAndExpiredChallenge() {
        val bad = listOf(
            challenge.copy(deploymentId = fields.groupId), challenge.copy(ownerUserId = recipient),
            challenge.copy(recipientUserId = owner), challenge.copy(roomId = fields.groupId),
            challenge.copy(familyId = deployment), challenge.copy(intentDigest = "cc".repeat(32)),
            challenge.copy(nonce = "00".repeat(32)), challenge.copy(expiresAtMicros = now),
            challenge.copy(expiresAtMicros = now + 60_000_001L),
        )
        for (c in bad) {
            try {
                PairDeliveryAckTranscript.build(fields, owner, recipient, c, deployment, now)
                fail("wrong challenge accepted")
            } catch (_: TrustedPairJoinException) {
                // expected
            }
        }
        val tr = PairDeliveryAckTranscript.build(fields, owner, recipient, challenge, deployment, now)
        try {
            tr.requireFresh(challenge.expiresAtMicros)
            fail("expired proof allowed")
        } catch (_: TrustedPairJoinException) {
            // expected
        }
    }
}
