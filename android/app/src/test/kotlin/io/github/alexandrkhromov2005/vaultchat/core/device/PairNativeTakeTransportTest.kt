package io.github.alexandrkhromov2005.vaultchat.core.device

import android.util.JsonReader
import android.util.JsonToken
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.io.StringReader
import java.net.Proxy
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.Authenticator
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ResponseBody
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import retrofit2.Response

/** Public exact TAKE response; only the ephemeral owner fixture uses the wire. */
internal class NativePairTakeResult(
    val binding: String,
    val reference: String,
    val wireDigest: String,
    val roomId: String,
    val groupId: String,
    val peerUserId: String,
    val peerDeviceId: String,
    val trustVersion: Long,
    val wire: ByteArray,
    val notBeforeMicros: Long,
    val notAfterMicros: Long,
    val boundAtMicros: Long,
    val expiresAtMicros: Long,
) {
    override fun toString() = "[synthetic TAKE result]"
}

/** Strict test-only wire for the real, unregistered Go acceptance mux. */
internal object NativePairTakeWire {
    private const val DAY_MICROS = 86_400_000_000L
    private val mediaType = "application/json".toMediaType()
    private fun reject(): Nothing = throw TrustedPairInitiationException()
    private fun uuid(value: String) = value.takeIf(DeviceIdentityCrypto::isCanonicalUuid) ?: reject()
    private fun decimal(value: String) = value.toLongOrNull()?.takeIf { it > 0L && it.toString() == value } ?: reject()
    private fun positive(value: Long) = value.takeIf { it > 0L }?.toString() ?: reject()
    private fun encodeHex(value: String, size: Int): String {
        if (value.length != size * 2 || value.all { it == '0' } || value.any { it !in '0'..'9' && it !in 'a'..'f' }) reject()
        return Base64.getEncoder().encodeToString(value.hexToByteArray())
    }
    private fun bytes(value: String, min: Int, max: Int): ByteArray {
        val raw = try { Base64.getDecoder().decode(value) } catch (_: IllegalArgumentException) { reject() }
        if (raw.size !in min..max || Base64.getEncoder().encodeToString(raw) != value) { raw.fill(0); reject() }
        return raw
    }
    private fun digest(value: String): String {
        val raw = bytes(value, 32, 32)
        if (raw.all { it == 0.toByte() }) reject()
        return raw.toHexString()
    }
    private fun fields(f: PairDeliveryTakeFields) = buildJsonObject {
        require(f.ownerDeviceId != f.recipientDeviceId)
        put("group_id", uuid(f.groupId)); put("owner_device_id", uuid(f.ownerDeviceId)); put("recipient_device_id", uuid(f.recipientDeviceId))
        put("owner_trust", positive(f.ownerTrust)); put("recipient_trust", positive(f.recipientTrust))
    }
    fun challengeRequest(f: PairDeliveryTakeFields): RequestBody = buildJsonObject {
        put("room_id", uuid(f.roomId)); put("fields", fields(f))
    }.toString().toRequestBody(mediaType)
    fun takeRequest(tr: PairDeliveryTakeTranscript, signature: ByteArray): RequestBody = buildJsonObject {
        put("room_id", uuid(tr.fields.roomId)); put("fields", fields(tr.fields))
        put("nonce", encodeHex(tr.challenge.nonce, 32)); put("signature", encodeHex(signature.toHexString(), 64))
    }.toString().toRequestBody(mediaType)

    private fun decode(body: ResponseBody, envelope: String, keys: Set<String>, max: Long): Map<String, String> {
        val type = body.contentType()
        if (type == null || type.type != "application" || type.subtype != "json" || body.contentLength() > max) reject()
        val source = body.source()
        if (source.request(max + 1)) reject()
        val text = try { source.readByteArray().decodeToString(throwOnInvalidSequence = true) }
            catch (_: java.nio.charset.CharacterCodingException) { reject() }
        if (text.startsWith('\uFEFF')) reject()
        try {
            JsonReader(StringReader(text)).use { reader ->
                reader.isLenient = false
                reader.beginObject()
                if (!reader.hasNext() || reader.nextName() != envelope) reject()
                reader.beginObject()
                val result = mutableMapOf<String, String>()
                while (reader.hasNext()) {
                    val name = reader.nextName()
                    if (name !in keys || name in result || reader.peek() != JsonToken.STRING) reject()
                    result[name] = reader.nextString()
                }
                reader.endObject()
                if (result.keys != keys || reader.hasNext()) reject()
                reader.endObject()
                if (reader.peek() != JsonToken.END_DOCUMENT) reject()
                return result
            }
        } catch (_: java.io.IOException) { reject() }
        catch (_: IllegalStateException) { reject() }
    }

    private fun publishFields(scope: PairDeliveryManifestScope, manifest: String) = buildJsonObject {
        put("fields", fields(PairDeliveryTakeFields(scope.roomId, scope.groupId, scope.ownerDeviceId, scope.recipientDeviceId, scope.ownerTrust, scope.recipientTrust)))
        put("binding", encodeHex(scope.binding, 32)); put("reference", encodeHex(scope.reference, 32)); put("manifest", encodeHex(manifest, 32))
    }
    fun publishChallengeRequest(scope: PairDeliveryManifestScope, manifest: String): RequestBody = buildJsonObject {
        put("room_id", uuid(scope.roomId)); put("fields", publishFields(scope, manifest))
    }.toString().toRequestBody(mediaType)
    fun publishRequest(tr: PairDeliveryPublishTranscript, sig: PairDeliveryPublishSignatures, commit: ByteArray, welcome: ByteArray, tree: ByteArray): RequestBody {
        tr.requireExactArtifacts(commit, welcome, tree)
        return buildJsonObject {
            put("room_id", uuid(tr.scope.roomId)); put("fields", publishFields(tr.scope, tr.manifestDigest))
            put("nonce", encodeHex(tr.challenge.nonce, 32)); put("signature", encodeHex(sig.outer.toHexString(), 64))
            put("artifacts", buildJsonObject {
                put("commit", Base64.getEncoder().encodeToString(commit)); put("welcome", Base64.getEncoder().encodeToString(welcome))
                put("tree", Base64.getEncoder().encodeToString(tree)); put("owner_signature", encodeHex(sig.stable.toHexString(), 64))
            })
        }.toString().toRequestBody(mediaType)
    }
    fun publishChallenge(body: ResponseBody): PairDeliveryPublishChallenge = challenge(body).let {
        PairDeliveryPublishChallenge(it.deploymentId, it.familyId, it.roomId, it.ownerUserId, it.recipientUserId, it.intentDigest, it.nonce, it.expiresAtMicros)
    }
    fun publishReceipt(body: ResponseBody): PairDeliveryPublishReceipt {
        val m = decode(body, "receipt", setOf("binding", "manifest", "published_at_unix_micros", "expires_at_unix_micros"), 4096L)
        return PairDeliveryPublishReceipt(digest(m.getValue("binding")), digest(m.getValue("manifest")), decimal(m.getValue("published_at_unix_micros")), decimal(m.getValue("expires_at_unix_micros")))
    }

    fun challenge(body: ResponseBody): PairDeliveryTakeChallenge {
        val m = decode(body, "challenge", setOf("deployment", "family", "room_id", "owner_user_id", "recipient_user_id", "intent_digest", "nonce", "expires_at_unix_micros"), 4096L)
        return PairDeliveryTakeChallenge(uuid(m.getValue("deployment")), uuid(m.getValue("family")), uuid(m.getValue("room_id")),
            uuid(m.getValue("owner_user_id")), uuid(m.getValue("recipient_user_id")), digest(m.getValue("intent_digest")),
            digest(m.getValue("nonce")), decimal(m.getValue("expires_at_unix_micros")))
    }

    fun take(body: ResponseBody, f: PairDeliveryTakeFields, expectedPeer: String, nowMicros: Long): NativePairTakeResult {
        val m = decode(body, "result", setOf("binding", "reference", "wire_digest", "room_id", "group_id", "peer_user_id", "peer_device_id", "trust_version", "wire", "not_before_unix_micros", "not_after_unix_micros", "bound_at_unix_micros", "expires_at_unix_micros"), 32 * 1024L)
        val room = uuid(m.getValue("room_id")); val group = uuid(m.getValue("group_id"))
        val peer = uuid(m.getValue("peer_user_id")); val device = uuid(m.getValue("peer_device_id")); val trust = decimal(m.getValue("trust_version"))
        val nb = decimal(m.getValue("not_before_unix_micros")); val na = decimal(m.getValue("not_after_unix_micros"))
        val at = decimal(m.getValue("bound_at_unix_micros")); val ex = decimal(m.getValue("expires_at_unix_micros"))
        if (room != f.roomId || group != f.groupId || peer != expectedPeer || device != f.recipientDeviceId || trust != f.recipientTrust ||
            nb > at || at > nowMicros || ex <= nowMicros || ex <= at || ex - at > DAY_MICROS || na <= ex || na - ex < DAY_MICROS ||
            nb % 1_000_000L != 0L || na % 1_000_000L != 0L
        ) reject()
        val binding = digest(m.getValue("binding")); val ref = digest(m.getValue("reference")); val wireDigest = digest(m.getValue("wire_digest"))
        val wire = bytes(m.getValue("wire"), 1, 16 * 1024)
        if (DeviceIdentityCrypto.sha256Hex(wire) != wireDigest) { wire.fill(0); reject() }
        return NativePairTakeResult(binding, ref, wireDigest, room, group, peer, device, trust, wire, nb, na, at, ex)
    }
}

/**
 * Test-only one-shot transport using exactly the independently pinned local
 * HTTPS fixture client. Authorization never crosses a rendezvous file. No
 * default route, public client introduction, retry or legacy fallback.
 */
internal class NativePairTakeTransport(
    private val client: OkHttpClient,
    private val sessions: SessionManager,
    private val captured: SessionState.SignedIn,
    private val origin: ServerAddress,
) {
    init {
        require(origin.url.isHttps && origin.url.host == "127.0.0.1" && captured.server == origin)
        require(!client.followRedirects && !client.followSslRedirects && !client.retryOnConnectionFailure &&
            client.proxy == Proxy.NO_PROXY && client.authenticator == Authenticator.NONE && client.proxyAuthenticator == Authenticator.NONE)
    }
    private fun requireCurrent() {
        if (sessions.state.value !== captured || captured.server != origin) throw TrustedPairInitiationException()
    }
    private suspend fun <T : Any> post(path: String, request: RequestBody, gate: suspend () -> Unit, decode: (ResponseBody) -> T): T {
        require(path in setOf("pair-delivery/take/challenge", "pair-delivery/take", "pair-delivery/publish/challenge", "pair-delivery/publish"))
        requireCurrent()
        var pending: T? = null
        try {
            val result = sessions.authorizedOnce(captured) { authorization ->
                requireCurrent()
                gate()
                requireCurrent()
                val answer = withContext(Dispatchers.IO) {
                    requireCurrent()
                    val call = Request.Builder().url(origin.url.newBuilder().addPathSegments(path).build())
                        .header("Authorization", authorization).post(request).build()
                    client.newCall(call).execute().use { response ->
                        if (response.code != 200 || response.header("Cache-Control") != "no-store" || response.handshake == null) throw TrustedPairInitiationException()
                        decode(response.body ?: throw TrustedPairInitiationException()).also { pending = it }
                    }
                }
                requireCurrent()
                Response.success(answer)
            }.body
            pending = null
            return result
        } finally { (pending as? NativePairTakeResult)?.wire?.fill(0) }
    }
    suspend fun publishChallenge(scope: PairDeliveryManifestScope, manifest: String, gate: suspend () -> Unit): PairDeliveryPublishChallenge =
        post("pair-delivery/publish/challenge", NativePairTakeWire.publishChallengeRequest(scope, manifest), gate, NativePairTakeWire::publishChallenge)
    suspend fun publish(tr: PairDeliveryPublishTranscript, sig: PairDeliveryPublishSignatures, commit: ByteArray, welcome: ByteArray, tree: ByteArray,
        now: () -> Long, gate: suspend () -> Unit): PairDeliveryPublishReceipt =
        post("pair-delivery/publish", NativePairTakeWire.publishRequest(tr, sig, commit, welcome, tree),
            { gate(); tr.requireFresh(now()); tr.requireExactArtifacts(commit, welcome, tree) }) {
            NativePairTakeWire.publishReceipt(it).also { receipt -> tr.verifyReceipt(receipt, now()) }
        }

    suspend fun challenge(fields: PairDeliveryTakeFields, gate: suspend () -> Unit): PairDeliveryTakeChallenge =
        post("pair-delivery/take/challenge", NativePairTakeWire.challengeRequest(fields), gate, NativePairTakeWire::challenge)
    suspend fun take(tr: PairDeliveryTakeTranscript, signature: ByteArray, expectedPeer: String, now: () -> Long, gate: suspend () -> Unit): NativePairTakeResult =
        post("pair-delivery/take", NativePairTakeWire.takeRequest(tr, signature), { gate(); tr.requireFresh(now()) }) {
            NativePairTakeWire.take(it, tr.fields, expectedPeer, now())
        }
}

@RunWith(RobolectricTestRunner::class)
class PairNativeTakeTransportTest {
    private val f = PairDeliveryTakeFields("00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b1",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01", 1, 1)
    private val peer = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val now = 1_700_000_000_100_000L
    private val b64 = Base64.getEncoder()
    private fun base(value: ByteArray) = b64.encodeToString(value)
    private fun result(wire: ByteArray): String = """{"result":{"binding":"${base(ByteArray(32){1})}","reference":"${base(ByteArray(32){2})}","wire_digest":"${base(DeviceIdentityCrypto.sha256Hex(wire).hexToByteArray())}","room_id":"${f.roomId}","group_id":"${f.groupId}","peer_user_id":"$peer","peer_device_id":"${f.recipientDeviceId}","trust_version":"1","wire":"${base(wire)}","not_before_unix_micros":"1699999999000000","not_after_unix_micros":"1700172800000000","bound_at_unix_micros":"1700000000000000","expires_at_unix_micros":"1700086400000000"}}"""
    @Test fun strictChallengeWireRejectsUnknownDuplicateAndNoncanonicalBytes() {
        val raw = """{"challenge":{"deployment":"00000000-0000-4000-8000-0000000000d1","family":"00000000-0000-4000-8000-0000000000f1","room_id":"${f.roomId}","owner_user_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","recipient_user_id":"$peer","intent_digest":"${base(ByteArray(32){1})}","nonce":"${base(ByteArray(32){2})}","expires_at_unix_micros":"1700000060000000"}}"""
        fun decode(s: String) = s.toResponseBody("application/json".toMediaType()).use(NativePairTakeWire::challenge)
        assertEquals("02".repeat(32), decode(raw).nonce)
        for (invalid in listOf(raw.replace("\"family\":", "\"unknown\":"), raw.replace("\"family\":", "\"family\":\"duplicate\",\"family\":"),
            raw.replace(base(ByteArray(32){2}), base(ByteArray(32){2}).trimEnd('=')))) {
            assertThrows(TrustedPairInitiationException::class.java) { decode(invalid) }
        }
    }

    @Test fun strictPublishReceiptRejectsWrongDuplicateNoncanonicalOrMissingFields() {
        val raw = """{"receipt":{"binding":"${base(ByteArray(32){1})}","manifest":"${base(ByteArray(32){2})}","published_at_unix_micros":"1700000000000000","expires_at_unix_micros":"1700086400000000"}}"""
        fun decode(s: String) = s.toResponseBody("application/json".toMediaType()).use(NativePairTakeWire::publishReceipt)
        assertEquals("02".repeat(32), decode(raw).manifestDigest)
        for (invalid in listOf(raw.replace("\"manifest\":", "\"wrong\":"), raw.replace("\"manifest\":", "\"manifest\":\"duplicate\",\"manifest\":"),
            raw.replace(base(ByteArray(32){2}), base(ByteArray(32){2}).trimEnd('=')), raw.replace("1700086400000000", "01700086400000000"))) {
            assertThrows(TrustedPairInitiationException::class.java) { decode(invalid) }
        }
    }

    @Test fun exactBoundedResultAndWrongScopeDigestOrDuplicatesDenied() {
        val wire = ByteArray(16 * 1024) { 0x42 }
        val raw = result(wire)
        fun decode(s: String) = s.toResponseBody("application/json".toMediaType()).use { NativePairTakeWire.take(it, f, peer, now) }
        val got = decode(raw)
        assertArrayEquals(wire, got.wire)
        got.wire.fill(0)
        for (invalid in listOf(raw.replace(f.groupId, f.roomId), raw.replace(peer, f.groupId),
            raw.replace("\"trust_version\":\"1\"", "\"trust_version\":\"2\""),
            raw.replace("\"trust_version\":\"1\"", "\"trust_version\":\"1\",\"trust_version\":\"1\""),
            raw.replace(base(wire), base(ByteArray(wire.size){0x41})), raw.replace("1700086400000000", "1700000000000000"))) {
            assertThrows(TrustedPairInitiationException::class.java) { decode(invalid) }
        }
    }
}
