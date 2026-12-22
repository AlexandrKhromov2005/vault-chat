package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustDto
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustPublishRequest
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.time.Instant
import java.time.OffsetDateTime
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.*

const val DEVICE_TRUST_MAX_WIRE_BYTES: Int = 64 * 1024
const val DEVICE_TRUST_MAX_JSON_BYTES: Int = 256 * 1024

private const val KEY_PACKAGE_MAX_HEX_CHARS: Int = 32_768
private const val KEY_PACKAGE_MAX_JSON_CHARS: Int = 2_048
private const val INVALID_KEY_PACKAGE: String = "invalid key package"
private const val NIL_UUID: String = "00000000-0000-0000-0000-000000000000"

enum class DeviceTrustOperation { ADD, REVOKE_OR_UPDATE }

data class DeviceTrustAccepted(val stateJson: String, val version: ULong)

data class DeviceTrustPending(
    val operation: DeviceTrustOperation,
    val baseVersion: ULong,
    val version: ULong,
    val stateJson: String,
    val listWire: String,
    val linkWire: String?,
)

data class DeviceTrustSnapshot(
    val accepted: DeviceTrustAccepted?,
    val pending: DeviceTrustPending?,
)

data class DeviceTrustPreview(
    val userId: String,
    val version: ULong,
    val listWire: String,
    val linkWire: String?,
    val updatedAt: String,
    val listJson: String,
    val linkJson: String?,
)

data class DeviceTrustPublicationRequest(
    val unsignedListJson: String,
    val peerListSignatures: List<DeviceTrustSignature>,
    val unsignedLinkJson: String,
    val peerLinkSignatures: DeviceTrustLinkSignatures,
    val localLinkRole: DeviceTrustLinkRole,
    val now: ULong,
)

data class DeviceTrustSignature(val deviceId: String, val signature: String)
data class DeviceTrustLinkSignatures(val oldSignature: String? = null, val newSignature: String? = null)
enum class DeviceTrustLinkRole { OLD, NEW }

open class DeviceTrustException(message: String, cause: Throwable? = null) : Exception(message, cause)
class DeviceTrustConflictException(message: String = "device trust conflict") : DeviceTrustException(message)
class DeviceTrustStorageException(message: String, cause: Throwable? = null) : DeviceTrustException(message, cause)

interface DeviceTrustStore {
    suspend fun load(): DeviceTrustSnapshot
    suspend fun compareAndWrite(
        expected: DeviceTrustSnapshot,
        replacement: DeviceTrustSnapshot,
    ): DeviceTrustSnapshot
}

interface DeviceTrustEngine {
    fun decodeList(wire: String): String
    fun decodeLink(wire: String): String
    fun bootstrap(stateJson: String): String
    fun acceptAdd(stateJson: String, linkWire: String, listWire: String, now: ULong): String
    fun acceptRevokeOrUpdate(stateJson: String, listWire: String, now: ULong): String
    fun listSigningPayload(unsignedJson: String): String
    fun linkSigningPayload(unsignedJson: String): String
    fun assembleList(signedJson: String): String
    fun assembleLink(signedJson: String): String
    fun encodeList(signedJson: String): String
    fun encodeLink(signedJson: String): String
    fun keyPackageMetadata(
        stateJson: String,
        expectedUserId: String,
        expectedDeviceId: String,
        keyPackageHex: String,
        now: ULong,
    ): String
}

interface DeviceTrustIdentitySigner {
    suspend fun registeredIdentity(): DeviceIdentityMetadata
    suspend fun sign(identity: DeviceIdentityMetadata, payload: ByteArray): ByteArray
}

interface DeviceTrustApi {
    fun isCurrentSession(session: SessionState.SignedIn): Boolean
    fun assertCurrentSession(session: SessionState.SignedIn) {
        if (!isCurrentSession(session)) throw DeviceIdentityUnauthenticatedException()
    }
    suspend fun get(session: SessionState.SignedIn, userId: String): DeviceTrustDto
    suspend fun publish(session: SessionState.SignedIn, request: DeviceTrustPublishRequest): DeviceTrustDto
}

class DeviceTrustManager(
    private val store: DeviceTrustStore,
    private val api: DeviceTrustApi,
    private val engine: DeviceTrustEngine,
    private val signer: DeviceTrustIdentitySigner,
    private val server: String,
    private val accountId: String,
    private val subjectUserId: String = accountId,
) {
    init {
        DeviceIdentityCrypto.requireCanonicalServer(server)
        DeviceIdentityCrypto.requireCanonicalUuid(accountId)
        DeviceIdentityCrypto.requireCanonicalUuid(subjectUserId)
    }

    private fun current(session: SessionState.SignedIn) {
        if (session.server.toString() != server || session.userId != accountId) {
            throw DeviceIdentityUnauthenticatedException()
        }
        api.assertCurrentSession(session)
    }

    suspend fun status(session: SessionState.SignedIn): DeviceTrustSnapshot {
        current(session)
        return store.load().also { current(session) }
    }

    suspend fun keyPackageMetadata(
        session: SessionState.SignedIn,
        expectedDeviceId: String,
        keyPackageHex: String,
    ): String {
        current(session)
        validateKeyPackageRequest(expectedDeviceId, keyPackageHex)
        val before = status(session)
        val accepted = base(before)
        val acceptedVersion = try {
            version(accepted.stateJson)
        } catch (_: Exception) {
            throw DeviceTrustConflictException()
        }
        if (acceptedVersion != accepted.version) throw DeviceTrustConflictException()
        val now = Instant.now().epochSecond
        if (now < 0) invalidKeyPackage()
        current(session)
        val metadata = try {
            engine.keyPackageMetadata(
                accepted.stateJson,
                subjectUserId,
                expectedDeviceId,
                keyPackageHex,
                now.toULong(),
            )
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            invalidKeyPackage()
        }
        current(session)
        val after = status(session)
        if (after != before) throw DeviceTrustConflictException()
        return validateKeyPackageMetadata(metadata, subjectUserId, expectedDeviceId, accepted.version)
    }

    private fun validate(dto: DeviceTrustDto) {
        require(dto.userId == subjectUserId && dto.version > 0 && dto.updatedAt.length <= 64)
        OffsetDateTime.parse(dto.updatedAt)
        wire(dto.listWire)
        dto.linkWire?.let(::wire)
    }

    suspend fun preview(session: SessionState.SignedIn): DeviceTrustPreview {
        current(session)
        val dto = withTimeout(30_000) { api.get(session, subjectUserId) }
        current(session)
        validate(dto)
        val list = engine.decodeList(dto.listWire)
        val link = dto.linkWire?.let(engine::decodeLink)
        require(version(list) == dto.version.toULong())
        if (link != null) require(version(link, "list_version") == dto.version.toULong())
        current(session)
        return DeviceTrustPreview(dto.userId, dto.version.toULong(), dto.listWire, dto.linkWire, dto.updatedAt, list, link)
    }

    private fun version(json: String, field: String = "version"): ULong {
        val fields = Json.parseToJsonElement(bounded(json)).jsonObject
        require(fields["user_id"] == JsonPrimitive(subjectUserId))
        val number = fields.getValue(field).jsonPrimitive
        require(!number.isString)
        return number.content.toULong().also { require(it > 0uL) }
    }

    private suspend fun commit(session: SessionState.SignedIn, before: DeviceTrustSnapshot, json: String): DeviceTrustAccepted {
        val accepted = DeviceTrustAccepted(json, version(json))
        val old = before.accepted
        if (old != null && (old.version == ULong.MAX_VALUE || accepted.version != old.version + 1uL)) {
            throw DeviceTrustConflictException()
        }
        current(session)
        store.compareAndWrite(before, DeviceTrustSnapshot(accepted, null))
        current(session)
        return accepted
    }

    // Bootstrap takes an explicit out-of-band state. Rust validates that state
    // without a clock. Only subsequent transitions consume a timestamp.
    suspend fun bootstrap(session: SessionState.SignedIn, stateJson: String): DeviceTrustAccepted {
        val before = status(session)
        if (before.accepted != null || before.pending != null) throw DeviceTrustConflictException()
        return commit(session, before, engine.bootstrap(bounded(stateJson)))
    }

    private fun base(snapshot: DeviceTrustSnapshot): DeviceTrustAccepted {
        if (snapshot.pending != null) throw DeviceTrustConflictException()
        return snapshot.accepted ?: throw DeviceTrustConflictException()
    }

    suspend fun acceptAdd(session: SessionState.SignedIn, listWire: String, linkWire: String, now: ULong): DeviceTrustAccepted {
        val before = status(session)
        val json = engine.acceptAdd(base(before).stateJson, wire(linkWire), wire(listWire), now)
        return commit(session, before, json)
    }

    suspend fun acceptRevokeOrUpdate(session: SessionState.SignedIn, listWire: String, now: ULong): DeviceTrustAccepted {
        val before = status(session)
        val json = engine.acceptRevokeOrUpdate(base(before).stateJson, wire(listWire), now)
        return commit(session, before, json)
    }

    suspend fun publish(session: SessionState.SignedIn, request: DeviceTrustPublicationRequest): DeviceTrustAccepted {
        require(accountId == subjectUserId)
        val before = status(session)
        val old = base(before)
        val identity = signer.registeredIdentity()
        require(identity.server == server && identity.userId == accountId && identity.state == DeviceIdentityState.REGISTERED)
        val pending = prepare(session, old, identity, request)
        current(session)
        val staged = store.compareAndWrite(before, before.copy(pending = pending))
        return send(session, staged)
    }

    private suspend fun prepare(
        session: SessionState.SignedIn,
        old: DeviceTrustAccepted,
        identity: DeviceIdentityMetadata,
        request: DeviceTrustPublicationRequest,
    ): DeviceTrustPending {
        require(old.version < Long.MAX_VALUE.toULong())
        val next = old.version + 1uL
        val list = bounded(request.unsignedListJson)
        val link = bounded(request.unsignedLinkJson)
        // Rust validates the original input (including duplicate fields) before JSON inspection.
        val listPayload = wire(engine.listSigningPayload(list))
        val linkPayload = wire(engine.linkSigningPayload(link))
        require(version(list) == next && version(link, "list_version") == next)
        val localOld = request.localLinkRole == DeviceTrustLinkRole.OLD
        val role = if (localOld) "old" else "new"
        val fields = Json.parseToJsonElement(link).jsonObject
        require(fields["${role}_device_id"] == JsonPrimitive(identity.deviceId))
        require(fields["${role}_public_key"] == JsonPrimitive(identity.publicKey.toHexString()))
        val peer = request.peerLinkSignatures
        require(if (localOld) peer.oldSignature == null else peer.newSignature == null)
        val remote = signature(requireNotNull(if (localOld) peer.newSignature else peer.oldSignature))
        require(request.peerListSignatures.size < 16)
        val peers = request.peerListSignatures.toList()
        require(peers.distinctBy { it.deviceId }.size == peers.size)
        peers.forEach {
            DeviceIdentityCrypto.requireCanonicalUuid(it.deviceId)
            require(it.deviceId != identity.deviceId)
            signature(it.signature)
        }
        suspend fun sign(payload: String): String {
            current(session)
            return signature(signer.sign(identity, payload.hexToByteArray()).toHexString())
        }
        val localLink = sign(linkPayload)
        val signedLink = extend(link, buildJsonObject {
            put("old_signature", if (localOld) localLink else remote)
            put("new_signature", if (localOld) remote else localLink)
        })
        val linkWire = wire(engine.encodeLink(engine.assembleLink(signedLink)))
        val signatures = peers + DeviceTrustSignature(identity.deviceId, sign(listPayload))
        val signedList = extend(list, buildJsonObject {
            putJsonArray("signatures") {
                signatures.sortedBy { it.deviceId }.forEach {
                    addJsonObject {
                        put("device_id", it.deviceId)
                        put("signature", it.signature)
                    }
                }
            }
        })
        val listWire = wire(engine.encodeList(engine.assembleList(signedList)))
        val state = engine.acceptAdd(old.stateJson, linkWire, listWire, request.now)
        require(version(state) == next)
        return DeviceTrustPending(DeviceTrustOperation.ADD, old.version, next, state, listWire, linkWire)
    }

    suspend fun retryPublication(session: SessionState.SignedIn): DeviceTrustAccepted {
        require(subjectUserId == accountId)
        return send(session, status(session))
    }

    private suspend fun send(session: SessionState.SignedIn, staged: DeviceTrustSnapshot): DeviceTrustAccepted {
        val pending = staged.pending ?: throw DeviceTrustConflictException()
        require(pending.baseVersion == staged.accepted?.version && pending.version <= Long.MAX_VALUE.toULong())
        val body = DeviceTrustPublishRequest(pending.version.toLong(), pending.listWire, pending.linkWire)
        current(session)
        val dto = withTimeout(30_000) {
            try {
                api.publish(session, body)
            } catch (e: ApiException) {
                if (e.status != 0 || e.code != ApiException.NETWORK) throw e
                current(session)
                api.get(session, accountId)
            }
        }
        current(session)
        validate(dto)
        if (dto.version != body.version || dto.listWire != body.listWire || dto.linkWire != body.linkWire) {
            throw DeviceTrustConflictException()
        }
        return commit(session, staged, pending.stateJson)
    }
}

private fun extend(json: String, extra: JsonObject): String =
    bounded(JsonObject(Json.parseToJsonElement(json).jsonObject + extra).toString())

private fun bounded(json: String): String {
    require(json.length in 1..DEVICE_TRUST_MAX_JSON_BYTES)
    require(json.encodeToByteArray(throwOnInvalidSequence = true).size <= DEVICE_TRUST_MAX_JSON_BYTES)
    return json
}

private fun signature(hex: String) = wire(hex).also { require(it.length == 128) }

private fun wire(hex: String): String {
    require(hex.length in 2..2 * DEVICE_TRUST_MAX_WIRE_BYTES && hex.length % 2 == 0)
    require(hex.all { it in '0'..'9' || it in 'a'..'f' })
    return hex
}

private val KEY_PACKAGE_FIELDS_NOT_BEFORE = setOf(
    "ref", "user_id", "device_id", "trust_version", "ciphersuite", "not_before", "not_after", "last_resort",
)
private fun invalidKeyPackage(): Nothing = throw DeviceTrustException(INVALID_KEY_PACKAGE)

private fun validateKeyPackageRequest(expectedDeviceId: String, keyPackageHex: String) {
    val validDevice = try {
        DeviceIdentityCrypto.requireCanonicalUuid(expectedDeviceId)
        expectedDeviceId != NIL_UUID
    } catch (_: Exception) {
        false
    }
    if (!validDevice) invalidKeyPackage()
    if (keyPackageHex.length !in 2..KEY_PACKAGE_MAX_HEX_CHARS ||
        keyPackageHex.length % 2 != 0 ||
        keyPackageHex.any { it !in '0'..'9' && it !in 'a'..'f' }
    ) {
        invalidKeyPackage()
    }
}

private fun validateKeyPackageMetadata(
    raw: String,
    expectedUserId: String,
    expectedDeviceId: String,
    version: ULong,
): String {
    try {
        if (raw.length !in 1..KEY_PACKAGE_MAX_JSON_CHARS) invalidKeyPackage()
        if (raw.encodeToByteArray(throwOnInvalidSequence = true).size > KEY_PACKAGE_MAX_JSON_CHARS) invalidKeyPackage()
        val obj = Json.parseToJsonElement(raw) as? JsonObject ?: invalidKeyPackage()
        if (obj.toString() != raw) invalidKeyPackage()
        if (obj.keys != KEY_PACKAGE_FIELDS_NOT_BEFORE) invalidKeyPackage()
        val ref = obj.requireStringField("ref")
        if (ref.length != 64 || ref.any { it !in '0'..'9' && it !in 'a'..'f' }) invalidKeyPackage()
        if (obj.requireStringField("user_id") != expectedUserId) invalidKeyPackage()
        if (obj.requireStringField("device_id") != expectedDeviceId) invalidKeyPackage()
        if (obj.requireStringField("trust_version") != version.toString()) invalidKeyPackage()
        val ciphersuite = obj["ciphersuite"] as? JsonPrimitive ?: invalidKeyPackage()
        if (ciphersuite.isString || ciphersuite.content != "1") invalidKeyPackage()
        validateU64Decimal(obj.requireStringField("not_before"))
        validateU64Decimal(obj.requireStringField("not_after"))
        val lastResort = obj["last_resort"] as? JsonPrimitive ?: invalidKeyPackage()
        if (lastResort.isString || (lastResort.content != "true" && lastResort.content != "false")) {
            invalidKeyPackage()
        }
        return raw
    } catch (e: Exception) {
        if (e is kotlinx.coroutines.CancellationException) throw e
        invalidKeyPackage()
    }
}

private fun JsonObject.requireStringField(name: String): String {
    val primitive = this[name] as? JsonPrimitive ?: invalidKeyPackage()
    if (!primitive.isString) invalidKeyPackage()
    return primitive.content
}

private fun validateU64Decimal(value: String) {
    if (value == "0") return
    if (value.isEmpty() || value.length > 20 || value[0] !in '1'..'9' ||
        value.any { it !in '0'..'9' } || value.toULongOrNull() == null
    ) {
        invalidKeyPackage()
    }
}
