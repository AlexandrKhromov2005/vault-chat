package io.github.alexandrkhromov2005.vaultchat.core.device

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.util.Base64

@RunWith(RobolectricTestRunner::class)
class PairDeliveryAckWireTest {
    private val group = "00000000-0000-4000-8000-0000000000a1"
    private val room = "00000000-0000-4000-8000-0000000000b1"
    private val owner = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val recipient = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val deployment = "00000000-0000-4000-8000-0000000000d1"
    private val family = "00000000-0000-4000-8000-0000000000f1"
    private val f = PairDeliveryAckFields(room, group, owner, recipient, 3L, 7L, "11".repeat(32), "ab".repeat(32), "cd".repeat(32))
    private val contentType = "application/json".toMediaType()
    private fun b64(value: String) = Base64.getEncoder().encodeToString(value.hexToByteArray())
    private val challenge = """{"challenge":{"deployment":"$deployment","family":"$family","room_id":"$room","owner_user_id":"$owner","recipient_user_id":"$recipient","intent_digest":"${b64("11".repeat(32))}","nonce":"${b64("ab".repeat(32))}","expires_at_unix_micros":"1700000060000000"}}"""
    private val receipt = """{"receipt":{"binding":"${b64(f.binding)}","manifest":"${b64(f.manifestDigest)}","ack_digest":"${b64("de".repeat(32))}","recipient_signature":"${b64("ab".repeat(64))}","acknowledged_at_unix_micros":"1700000000000000","expires_at_unix_micros":"1700000060000000"}}"""

    @Test fun exactProtoJsonChallengeAndReceiptProjection() {
        assertEquals(PairDeliveryAckChallenge(deployment, family, room, owner, recipient, "11".repeat(32), "ab".repeat(32), 1_700_000_060_000_000L), challenge.toResponseBody(contentType).use(PairDeliveryAckWire::challenge))
        assertEquals(PairDeliveryAckReceipt(f.binding, f.manifestDigest, "de".repeat(32), "ab".repeat(64), 1_700_000_000_000_000L, 1_700_000_060_000_000L), receipt.toResponseBody(contentType).use(PairDeliveryAckWire::receipt))
        val expected = """{"room_id":"$room","fields":{"fields":{"group_id":"$group","owner_device_id":"$owner","recipient_device_id":"$recipient","owner_trust":"3","recipient_trust":"7"},"binding":"${b64(f.binding)}","reference":"${b64(f.reference)}","manifest":"${b64(f.manifestDigest)}"}}"""
        val request = Buffer().also(PairDeliveryAckWire.challengeRequest(f)::writeTo).readUtf8()
        assertEquals(expected, request)
        val submission = PairDeliveryAckSubmission(f,"22".repeat(32),"aa".repeat(64),"bb".repeat(64))
        val actual = Buffer().also(PairDeliveryAckWire.ackRequest(submission)::writeTo).readUtf8()
        assertEquals(expected.dropLast(1) + ""","nonce":"${b64(submission.nonce)}","signature":"${b64(submission.proofSignature)}","recipient_signature":"${b64(submission.recipientSignature)}"}""", actual)
    }

    @Test fun strictChallengeWireRejectsDuplicatesAliasesMissingWrongTypesAndBounds() {
        val bad = listOf(
            challenge.replace("\"deployment\":", "\"deployment\":\"$deployment\",\"deployment\":"),
            challenge.replace("room_id", "roomId"), challenge.replace("\"family\":\"$family\",", ""),
            challenge.replace("\"1700000060000000\"", "1700000060000000"),
            challenge.replace("1700000060000000", "01700000060000000"),
            challenge.replace(b64("ab".repeat(32)), b64("ab".repeat(32)).trimEnd('=')),
            challenge.replace(b64("ab".repeat(32)), b64("00".repeat(32))),
            challenge.replace("\"family\":\"$family\"", "\"family\":null"),
            challenge + "{}", "\uFEFF" + challenge, challenge + " ".repeat(4096),
        )
        for (value in bad) {
            try {
                value.toResponseBody(contentType).use(PairDeliveryAckWire::challenge)
                fail("invalid challenge accepted")
            } catch (_: TrustedPairJoinException) { }
        }
        try {
            receipt.replace("\"binding\":", "\"unknown\":\"x\",\"binding\":").toResponseBody(contentType).use(PairDeliveryAckWire::receipt)
            fail("unknown receipt field accepted")
        } catch (_: TrustedPairJoinException) { }
    }

    private val statusFields = """{"fields":{"group_id":"$group","owner_device_id":"$owner","recipient_device_id":"$recipient","owner_trust":"3","recipient_trust":"7"},"binding":"${b64(f.binding)}","reference":"${b64(f.reference)}","manifest":"${b64(f.manifestDigest)}"}"""
    private val status = """{"result":{"room_id":"$room","owner_user_id":"$owner","recipient_user_id":"$recipient","fields":$statusFields,"epoch":"1","phase":"MANIFEST_OBSERVATION_PHASE_PUBLISHED","published_at_unix_micros":"1700000000000000","observed_at_unix_micros":"1700000000000001","expires_at_unix_micros":"1700000060000000"}}"""
    private val acknowledged = status.replace("MANIFEST_OBSERVATION_PHASE_PUBLISHED", "MANIFEST_OBSERVATION_PHASE_ACKNOWLEDGED").dropLast(2) +
        """, "ack":${receipt.removePrefix("{\"receipt\":").dropLast(1)}}}"""

    @Test fun exactNestedOwnerStatusProtoJsonProjection() {
        val published = status.toResponseBody(contentType).use(PairDeliveryAckWire::ownerStatus)
        assertEquals(PairDeliveryManifestObservation(f, owner, recipient, 1, PairManifestObservationPhase.PUBLISHED,
            1_700_000_000_000_000L, 1_700_000_000_000_001L, 1_700_000_060_000_000L, null), published)
        assertEquals(published.copy(phase=PairManifestObservationPhase.ACKNOWLEDGED,
            ack=receipt.toResponseBody(contentType).use(PairDeliveryAckWire::receipt)),
            acknowledged.toResponseBody(contentType).use(PairDeliveryAckWire::ownerStatus))
        val c = challenge.toResponseBody(contentType).use(PairDeliveryAckWire::ownerStatusChallenge)
        assertEquals(PairDeliveryManifestStatusChallenge(deployment,family,room,owner,recipient,"11".repeat(32),"ab".repeat(32),1_700_000_060_000_000L),c)
    }

    @Test fun nestedOwnerStatusRejectsUnknownDuplicateMissingWrongTypesAndBounds() {
        val invalid = listOf(
            status.replace("\"room_id\":", "\"room_id\":\"$room\",\"room_id\":"),
            status.replace("\"group_id\":", "\"group_id\":\"$group\",\"group_id\":"),
            status.replace("\"group_id\":", "\"unknown\":\"x\",\"group_id\":"),
            status.replace("\"fields\":$statusFields", "\"fields\":$statusFields,\"fields\":$statusFields"),
            status.replace("\"binding\":", "\"unknown\":\"x\",\"binding\":"),
            status.replace("\"owner_trust\":\"3\",", ""),
            status.replace("\"epoch\":\"1\"", "\"epoch\":1"),
            status.replace("\"epoch\":\"1\"", "\"epoch\":\"01\""),
            status.replace("MANIFEST_OBSERVATION_PHASE_PUBLISHED", "MANIFEST_OBSERVATION_PHASE_UNSPECIFIED"),
            status.replace("MANIFEST_OBSERVATION_PHASE_PUBLISHED", "MANIFEST_OBSERVATION_PHASE_ACKNOWLEDGED"),
            acknowledged.replace("MANIFEST_OBSERVATION_PHASE_ACKNOWLEDGED", "MANIFEST_OBSERVATION_PHASE_PUBLISHED"),
            acknowledged.replace("\"ack_digest\":", "\"ack_digest\":\"${b64("de".repeat(32))}\",\"ack_digest\":"),
            acknowledged.replace("\"recipient_signature\":", "\"unknown\":\"x\",\"recipient_signature\":"),
            status.replace(b64(f.reference),b64(f.reference).trimEnd('=')),
            status.replace(b64(f.reference),b64("00".repeat(32))),
            status.replace("\"fields\":$statusFields", "\"fields\":null"),
            status.dropLast(2) + ",\"ack\":null}}", status + "{}", "\uFEFF" + status, status + " ".repeat(4096),
        )
        for (bad in invalid) {
            assertThrows(TrustedPairJoinException::class.java) { bad.toResponseBody(contentType).use(PairDeliveryAckWire::ownerStatus) }
        }
        assertThrows(TrustedPairJoinException::class.java) { status.toResponseBody("text/plain".toMediaType()).use(PairDeliveryAckWire::ownerStatus) }
        assertThrows(TrustedPairJoinException::class.java) { (status.encodeToByteArray()+byteArrayOf(-1)).toResponseBody(contentType).use(PairDeliveryAckWire::ownerStatus) }
    }
}
