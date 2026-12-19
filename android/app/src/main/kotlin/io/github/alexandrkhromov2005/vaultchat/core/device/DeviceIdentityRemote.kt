package io.github.alexandrkhromov2005.vaultchat.core.device

/**
 * A device-identity failure that comes from the server or from validating its
 * response. [code] is stable and suitable for UI branching; [status] is the
 * HTTP status, or 0 when no response arrived. [retryAfterSeconds] is set when
 * Gateway sent `Retry-After`.
 */
open class DeviceIdentityRemoteException(
    code: String,
    message: String = code,
    val status: Int = 0,
    val retryAfterSeconds: Long? = null,
    cause: Throwable? = null,
) : DeviceIdentityException(message, cause, code) {
    val isUnauthenticated: Boolean get() = status == 401 || this.code == UNAUTHENTICATED

    companion object {
        const val NETWORK = "network"
        const val TIMEOUT = "timeout"
        const val REQUEST_TIMEOUT = "request_timeout"
        const val UNAVAILABLE = "unavailable"
        const val INTERNAL = "internal"
        const val INVALID_RESPONSE = "invalid_response"
        const val FAILED_PRECONDITION = "failed_precondition"
        const val ALREADY_EXISTS = "already_exists"
        const val KEY_CONFLICT = "key_conflict"
        const val REMOTE_REVOKED = "remote_revoked"
        const val REMOTE_MISSING = "remote_missing"
        const val REVOCATION_PENDING = "revocation_pending"
        const val UNAUTHENTICATED = "unauthenticated"
        const val NOT_FOUND = "not_found"
        const val HTTP_ERROR = "http_error"
    }
}

class DeviceIdentityInvalidResponseException(
    message: String = "invalid device identity response",
    cause: Throwable? = null,
) : DeviceIdentityRemoteException(DeviceIdentityRemoteException.INVALID_RESPONSE, message, cause = cause)

class DeviceIdentityKeyConflictException(
    message: String = "device identity key conflicts",
    cause: Throwable? = null,
) : DeviceIdentityRemoteException(DeviceIdentityRemoteException.KEY_CONFLICT, message, cause = cause)

class DeviceIdentityRemoteRevokedException(
    message: String = "device identity is revoked",
    cause: Throwable? = null,
) : DeviceIdentityRemoteException(DeviceIdentityRemoteException.REMOTE_REVOKED, message, cause = cause)

class DeviceIdentityRemoteMissingException(
    message: String = "registered device identity is missing on the server",
    cause: Throwable? = null,
) : DeviceIdentityRemoteException(DeviceIdentityRemoteException.REMOTE_MISSING, message, cause = cause)

class DeviceIdentityUnauthenticatedException(
    message: String = "session ended",
    status: Int = 401,
    cause: Throwable? = null,
) : DeviceIdentityRemoteException(DeviceIdentityRemoteException.UNAUTHENTICATED, message, status = status, cause = cause)
