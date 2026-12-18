package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import java.io.File
import java.security.SecureRandom
import java.util.UUID

enum class DeviceIdentityState(val wireValue: String) {
    LOCAL("local"),
    REGISTERED("registered"),
    REVOCATION_PENDING("revocation_pending"),
}

/** Public identity metadata; the seed is never part of this value. */
class DeviceIdentityMetadata internal constructor(
    val server: String,
    val userId: String,
    val deviceId: String,
    publicKeyBytes: ByteArray,
    val fingerprint: String,
    val state: DeviceIdentityState,
    val enrolledAt: String?,
) {
    private val keyBytes = publicKeyBytes.copyOf()
    val publicKey: ByteArray get() = keyBytes.copyOf()

    override fun equals(other: Any?): Boolean =
        other is DeviceIdentityMetadata && server == other.server && userId == other.userId &&
            deviceId == other.deviceId && keyBytes.contentEquals(other.keyBytes) &&
            fingerprint == other.fingerprint && state == other.state && enrolledAt == other.enrolledAt

    override fun hashCode(): Int {
        var result = server.hashCode()
        result = 31 * result + userId.hashCode()
        result = 31 * result + deviceId.hashCode()
        result = 31 * result + keyBytes.contentHashCode()
        result = 31 * result + fingerprint.hashCode()
        result = 31 * result + state.hashCode()
        result = 31 * result + (enrolledAt?.hashCode() ?: 0)
        return result
    }

    override fun toString(): String =
        "DeviceIdentityMetadata(server=$server, userId=$userId, deviceId=$deviceId, " +
            "fingerprint=$fingerprint, state=$state, enrolledAt=$enrolledAt)"
}

sealed interface BeginForgetResult {
    data object None : BeginForgetResult
    data class Pending(val identity: DeviceIdentityMetadata) : BeginForgetResult
}

open class DeviceIdentityException(message: String, cause: Throwable? = null) : Exception(message, cause)
class DeviceIdentityCorruptException(message: String, cause: Throwable? = null) : DeviceIdentityException(message, cause)
class DeviceIdentityStorageException(message: String, cause: Throwable? = null) : DeviceIdentityException(message, cause)
class DeviceIdentityMissingException(message: String = "device identity not found") : DeviceIdentityException(message)
class DeviceIdentityRevocationPendingException(
    message: String = "device identity revocation pending",
) : DeviceIdentityException(message)
class DeviceIdentityMismatchException(
    message: String = "device identity does not match",
) : DeviceIdentityException(message)

/** Behavioral stubs for the Red commit; the Green commit supplies persistence. */
class EncryptedFileDeviceIdentityStore(
    rootDir: File,
    server: String,
    userId: String,
    private val cipher: SessionCipher,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val random: SecureRandom = SecureRandom(),
    private val newDeviceId: () -> String = { UUID.randomUUID().toString() },
) {
    private val canonicalServer = DeviceIdentityCrypto.requireCanonicalServer(server)
    private val canonicalUserId = DeviceIdentityCrypto.requireCanonicalUuid(userId, "user ID")
    internal val identityFile = File(rootDir, identityFileName(canonicalServer, canonicalUserId))
    internal val lockFile = File(rootDir, ".${identityFile.name}.lock")

    suspend fun load(): DeviceIdentityMetadata? = throw UnsupportedOperationException("Red: identity load")

    suspend fun create(): DeviceIdentityMetadata = throw UnsupportedOperationException("Red: identity creation")

    suspend fun signEnrollment(
        userId: String,
        deviceId: String,
        publicKey: ByteArray,
        challenge: ByteArray,
    ): ByteArray = throw UnsupportedOperationException("Red: identity signing")

    suspend fun markRegistered(
        deviceId: String,
        publicKey: ByteArray,
        enrolledAt: String,
    ): DeviceIdentityMetadata = throw UnsupportedOperationException("Red: registered transition")

    suspend fun beginForget(): BeginForgetResult = throw UnsupportedOperationException("Red: begin forget")

    suspend fun completeForget(deviceId: String): Unit = throw UnsupportedOperationException("Red: complete forget")

    companion object {
        const val MAX_FILE_BYTES = 4096
        const val FORMAT_VERSION = 1

        internal fun identityFileName(server: String, userId: String): String =
            "device-identity-v1-${deviceIdentityStorageId(server, userId)}.json"
    }
}

internal fun deviceIdentityStorageId(server: String, userId: String): String {
    val domain = "vault-device-identity-storage-v1".encodeToByteArray()
    val serverBytes = server.encodeToByteArray()
    val userBytes = userId.encodeToByteArray()
    val material = ByteArray(domain.size + 4 + serverBytes.size + 4 + userBytes.size)
    var offset = 0
    domain.copyInto(material, offset)
    offset += domain.size
    offset = appendStorageField(material, offset, serverBytes)
    appendStorageField(material, offset, userBytes)
    return DeviceIdentityCrypto.sha256Hex(material)
}

private fun appendStorageField(output: ByteArray, offset: Int, field: ByteArray): Int {
    var position = offset
    output[position++] = (field.size ushr 24).toByte()
    output[position++] = (field.size ushr 16).toByte()
    output[position++] = (field.size ushr 8).toByte()
    output[position++] = field.size.toByte()
    field.copyInto(output, position)
    return position + field.size
}
