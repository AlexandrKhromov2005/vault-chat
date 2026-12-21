package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustDto
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustPublishRequest
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState

const val DEVICE_TRUST_MAX_WIRE_BYTES: Int = 64 * 1024
const val DEVICE_TRUST_MAX_JSON_BYTES: Int = 256 * 1024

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
    suspend fun status(session: SessionState.SignedIn): DeviceTrustSnapshot = TODO()
    suspend fun preview(session: SessionState.SignedIn): DeviceTrustPreview = TODO()
    suspend fun bootstrap(session: SessionState.SignedIn, stateJson: String, now: ULong): DeviceTrustAccepted = TODO()
    suspend fun acceptAdd(session: SessionState.SignedIn, listWire: String, linkWire: String, now: ULong): DeviceTrustAccepted = TODO()
    suspend fun acceptRevokeOrUpdate(session: SessionState.SignedIn, listWire: String, now: ULong): DeviceTrustAccepted = TODO()
    suspend fun publish(session: SessionState.SignedIn, request: DeviceTrustPublicationRequest): DeviceTrustAccepted = TODO()
    suspend fun retryPublication(session: SessionState.SignedIn): DeviceTrustAccepted = TODO()
}
