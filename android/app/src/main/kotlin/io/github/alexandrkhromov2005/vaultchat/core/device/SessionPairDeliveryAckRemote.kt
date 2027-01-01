package io.github.alexandrkhromov2005.vaultchat.core.device

import android.util.JsonReader
import android.util.JsonToken
import io.github.alexandrkhromov2005.vaultchat.core.net.NotRepeatable
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ResponseBody
import java.io.StringReader
import java.util.Base64

/**
 * Isolated acceptance adapter only: its caller must provision origin,
 * deployment and the authenticated current family from a trusted source
 * independently of challenge responses. Do not construct from a server
 * profile, unverified token or challenge. Production has no
 * provisioning/route and no call site for this class.
 */
internal class SessionPairDeliveryAckRemote(
    private val sessionManager: SessionManager,
    private val captured: SessionState.SignedIn,
    private val provisionedOrigin: ServerAddress,
    override val expectedDeploymentId: String,
    internal val expectedFamilyId: String,
) : PairDeliveryAckRemote {
    override val serverOrigin: String = provisionedOrigin.toString()

    init {
        require(provisionedOrigin.url.isHttps && captured.server == provisionedOrigin)
        require(DeviceIdentityCrypto.isCanonicalUuid(expectedDeploymentId))
        require(DeviceIdentityCrypto.isCanonicalUuid(expectedFamilyId))
        requireCurrent(captured)
    }

    /** Local concrete-resolver fence; no network request. */
    internal fun requireCapturedSession(session: SessionState.SignedIn) = requireCurrent(session)

    private fun requireCurrent(session: SessionState.SignedIn) {
        if (session !== captured || sessionManager.state.value !== captured || session.server != provisionedOrigin) {
            throw TrustedPairJoinException()
        }
    }

    override suspend fun issueChallengeOnce(
        session: SessionState.SignedIn,
        fields: PairDeliveryAckFields,
    ): PairDeliveryAckChallenge {
        requireCurrent(session)
        val request = PairDeliveryAckWire.challengeRequest(fields)
        val answer = sessionManager.authorizedOnce(captured) { authorization ->
            requireCurrent(session)
            pairDeliveryAckChallenge(authorization, request, NotRepeatable)
        }.body.use(PairDeliveryAckWire::challenge)
        requireCurrent(session)
        if (answer.deploymentId != expectedDeploymentId || answer.familyId != expectedFamilyId || answer.recipientUserId != captured.userId ||
            answer.roomId != fields.roomId
        ) throw TrustedPairJoinException()
        return answer
    }

    override suspend fun submitOnce(
        session: SessionState.SignedIn,
        submission: PairDeliveryAckSubmission,
        beforeSend: suspend () -> Unit,
    ): PairDeliveryAckReceipt {
        requireCurrent(session)
        val request = PairDeliveryAckWire.ackRequest(submission)
        val answer = sessionManager.authorizedOnce(captured) { authorization ->
            requireCurrent(session)
            beforeSend()
            requireCurrent(session)
            pairDeliveryAck(authorization, request, NotRepeatable)
        }.body.use(PairDeliveryAckWire::receipt)
        requireCurrent(session)
        return answer
    }
}

/** Exact Go protojson acceptance projection, not the permissive GatewayJson. */
internal object PairDeliveryAckWire {
    private const val MAX_BYTES = 4096L
    private val mediaType = "application/json".toMediaType()
    private fun reject(): Nothing = throw TrustedPairJoinException()

    private fun uuid(value: String): String = value.takeIf(DeviceIdentityCrypto::isCanonicalUuid) ?: reject()
    private fun positive(value: Long): String = value.takeIf { it > 0L }?.toString() ?: reject()
    private fun decimal(value: String): Long = value.toLongOrNull()?.takeIf { it > 0L && it.toString() == value } ?: reject()

    private fun encodeHex(value: String, size: Int): String {
        if (value.length != size * 2 || value.any { it !in '0'..'9' && it !in 'a'..'f' } || value.all { it == '0' }) reject()
        return Base64.getEncoder().encodeToString(value.hexToByteArray())
    }

    private fun decodeHex(value: String, size: Int): String {
        val bytes = try { Base64.getDecoder().decode(value) } catch (_: IllegalArgumentException) { reject() }
        if (bytes.size != size || bytes.all { it == 0.toByte() } || Base64.getEncoder().encodeToString(bytes) != value) reject()
        return bytes.toHexString()
    }

    private fun fields(f: PairDeliveryAckFields) = buildJsonObject {
        put("fields", buildJsonObject {
            put("group_id", uuid(f.groupId))
            put("owner_device_id", uuid(f.ownerDeviceId))
            put("recipient_device_id", uuid(f.recipientDeviceId))
            put("owner_trust", positive(f.ownerTrust))
            put("recipient_trust", positive(f.recipientTrust))
        })
        put("binding", encodeHex(f.binding, 32))
        put("reference", encodeHex(f.reference, 32))
        put("manifest", encodeHex(f.manifestDigest, 32))
    }

    fun challengeRequest(f: PairDeliveryAckFields): RequestBody = buildJsonObject {
        put("room_id", uuid(f.roomId))
        put("fields", fields(f))
    }.toString().toRequestBody(mediaType)

    fun ackRequest(s: PairDeliveryAckSubmission): RequestBody = buildJsonObject {
        put("room_id", uuid(s.fields.roomId))
        put("fields", fields(s.fields))
        put("nonce", encodeHex(s.nonce, 32))
        put("signature", encodeHex(s.proofSignature, 64))
        put("recipient_signature", encodeHex(s.recipientSignature, 64))
    }.toString().toRequestBody(mediaType)

    private fun <T> decodeEnvelope(body: ResponseBody, envelope: String, read: (JsonReader) -> T): T {
        val type = body.contentType()
        if (type == null || type.type != "application" || type.subtype != "json" || body.contentLength() > MAX_BYTES) reject()
        val source = body.source()
        if (source.request(MAX_BYTES + 1)) reject()
        val text = try { source.readByteArray().decodeToString(throwOnInvalidSequence = true) }
            catch (_: java.nio.charset.CharacterCodingException) { reject() }
        if (text.startsWith('\uFEFF')) reject()
        // JsonReader preserves duplicate tokens (unlike a parsed JsonObject).
        // Every allowed value is a JSON string; protojson serializes int64 as
        // decimal strings and bytes as canonical padded RFC4648 base64.
        try {
            JsonReader(StringReader(text)).use { reader ->
                reader.isLenient = false
                reader.beginObject()
                if (!reader.hasNext() || reader.nextName() != envelope) reject()
                val result = read(reader)
                if (reader.hasNext()) reject()
                reader.endObject()
                if (reader.peek() != JsonToken.END_DOCUMENT) reject()
                return result
            }
        } catch (_: java.io.IOException) { reject() }
        catch (_: IllegalStateException) { reject() }
    }

    private fun readStrings(reader: JsonReader, keys: Set<String>): Map<String, String> {
        reader.beginObject()
        val result = mutableMapOf<String, String>()
        while (reader.hasNext()) {
            val name = reader.nextName()
            if (name !in keys || name in result || reader.peek() != JsonToken.STRING) reject()
            result[name] = reader.nextString()
        }
        reader.endObject()
        if (result.keys != keys) reject()
        return result
    }

    private fun decode(body: ResponseBody, envelope: String, keys: Set<String>): Map<String, String> =
        decodeEnvelope(body, envelope) { readStrings(it, keys) }

    fun challenge(body: ResponseBody): PairDeliveryAckChallenge {
        val m = decode(body, "challenge", setOf("deployment", "family", "room_id", "owner_user_id", "recipient_user_id", "intent_digest", "nonce", "expires_at_unix_micros"))
        return PairDeliveryAckChallenge(uuid(m.getValue("deployment")), uuid(m.getValue("family")),
            uuid(m.getValue("room_id")), uuid(m.getValue("owner_user_id")), uuid(m.getValue("recipient_user_id")),
            decodeHex(m.getValue("intent_digest"), 32), decodeHex(m.getValue("nonce"), 32), decimal(m.getValue("expires_at_unix_micros")))
    }

    private val receiptKeys = setOf("binding", "manifest", "ack_digest", "recipient_signature", "acknowledged_at_unix_micros", "expires_at_unix_micros")

    fun receipt(body: ResponseBody): PairDeliveryAckReceipt = decodeEnvelope(body, "receipt", ::readReceipt)

    private fun readReceipt(reader: JsonReader): PairDeliveryAckReceipt {
        val m = readStrings(reader, receiptKeys)
        return PairDeliveryAckReceipt(decodeHex(m.getValue("binding"), 32), decodeHex(m.getValue("manifest"), 32),
            decodeHex(m.getValue("ack_digest"), 32), decodeHex(m.getValue("recipient_signature"), 64),
            decimal(m.getValue("acknowledged_at_unix_micros")), decimal(m.getValue("expires_at_unix_micros")))
    }

    fun ownerStatusChallenge(body: ResponseBody): PairDeliveryManifestStatusChallenge {
        val c = challenge(body)
        return PairDeliveryManifestStatusChallenge(c.deploymentId, c.familyId, c.roomId, c.ownerUserId, c.recipientUserId,
            c.intentDigest, c.nonce, c.expiresAtMicros)
    }

    fun ownerStatusRequest(transcript: PairDeliveryManifestStatusTranscript, signature: ByteArray): RequestBody = buildJsonObject {
        if (signature.size != 64 || signature.all { it == 0.toByte() }) reject()
        put("room_id", uuid(transcript.fields.roomId))
        put("fields", fields(transcript.fields))
        put("nonce", encodeHex(transcript.challenge.nonce, 32))
        put("signature", Base64.getEncoder().encodeToString(signature))
    }.toString().toRequestBody(mediaType)

    private data class StatusFields(val group: String, val owner: String, val recipient: String,
        val ownerTrust: Long, val recipientTrust: Long, val binding: String, val reference: String, val manifest: String)

    private fun readStatusFields(reader: JsonReader): StatusFields {
        val outerKeys = setOf("binding", "reference", "manifest")
        val outer = mutableMapOf<String, String>()
        var pair: Map<String, String>? = null
        reader.beginObject()
        while (reader.hasNext()) {
            val name = reader.nextName()
            if (name == "fields") {
                if (pair != null) reject()
                pair = readStrings(reader, setOf("group_id", "owner_device_id", "recipient_device_id", "owner_trust", "recipient_trust"))
            } else {
                if (name !in outerKeys || name in outer || reader.peek() != JsonToken.STRING) reject()
                outer[name] = reader.nextString()
            }
        }
        reader.endObject()
        if (outer.keys != outerKeys) reject()
        val p = pair ?: reject()
        return StatusFields(uuid(p.getValue("group_id")), uuid(p.getValue("owner_device_id")), uuid(p.getValue("recipient_device_id")),
            decimal(p.getValue("owner_trust")), decimal(p.getValue("recipient_trust")), decodeHex(outer.getValue("binding"), 32),
            decodeHex(outer.getValue("reference"), 32), decodeHex(outer.getValue("manifest"), 32))
    }

    fun ownerStatus(body: ResponseBody): PairDeliveryManifestObservation = decodeEnvelope(body, "result") { reader ->
        val keys = setOf("room_id", "owner_user_id", "recipient_user_id", "epoch", "phase", "published_at_unix_micros", "observed_at_unix_micros", "expires_at_unix_micros")
        val m = mutableMapOf<String, String>()
        var fields: StatusFields? = null
        var ack: PairDeliveryAckReceipt? = null
        reader.beginObject()
        while (reader.hasNext()) {
            when (val name = reader.nextName()) {
                "fields" -> { if (fields != null) reject(); fields = readStatusFields(reader) }
                "ack" -> { if (ack != null) reject(); ack = readReceipt(reader) }
                else -> {
                    if (name !in keys || name in m || reader.peek() != JsonToken.STRING) reject()
                    m[name] = reader.nextString()
                }
            }
        }
        reader.endObject()
        if (m.keys != keys) reject()
        val f = fields ?: reject()
        val phase = when (m.getValue("phase")) {
            "MANIFEST_OBSERVATION_PHASE_PUBLISHED" -> PairManifestObservationPhase.PUBLISHED
            "MANIFEST_OBSERVATION_PHASE_ACKNOWLEDGED" -> PairManifestObservationPhase.ACKNOWLEDGED
            else -> reject()
        }
        if ((phase == PairManifestObservationPhase.ACKNOWLEDGED) != (ack != null)) reject()
        PairDeliveryManifestObservation(PairDeliveryAckFields(uuid(m.getValue("room_id")), f.group, f.owner, f.recipient,
            f.ownerTrust, f.recipientTrust, f.binding, f.reference, f.manifest), uuid(m.getValue("owner_user_id")),
            uuid(m.getValue("recipient_user_id")), decimal(m.getValue("epoch")), phase, decimal(m.getValue("published_at_unix_micros")),
            decimal(m.getValue("observed_at_unix_micros")), decimal(m.getValue("expires_at_unix_micros")), ack)
    }
}
