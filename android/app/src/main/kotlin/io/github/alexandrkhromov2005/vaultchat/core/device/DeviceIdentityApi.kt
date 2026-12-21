package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceChallenge
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceChallengeRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceDto
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceEnrollmentCompletionRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.GatewayApi
import io.github.alexandrkhromov2005.vaultchat.core.net.NotRepeatable
import io.github.alexandrkhromov2005.vaultchat.core.net.noContent
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import retrofit2.Response

/**
 * Narrow transport used by [DeviceIdentityManager]. All four calls work for
 * the same captured [SessionState.SignedIn]; a 404 is reported as null/false
 * for lookup/revoke. Other failures are [ApiException]s or device-identity
 * exceptions and are classified by the manager.
 */
interface DeviceIdentityApi {
    /** Whether [session] is still the exact signed-in session of this API. */
    fun isCurrentSession(session: SessionState.SignedIn): Boolean

    /** Throws when [session] is no longer current. */
    fun assertCurrentSession(session: SessionState.SignedIn) {
        if (!isCurrentSession(session)) throw DeviceIdentityUnauthenticatedException()
    }

    suspend fun challenge(
        session: SessionState.SignedIn,
        deviceId: String,
        publicKey: String,
    ): DeviceChallenge

    suspend fun complete(
        session: SessionState.SignedIn,
        deviceId: String,
        publicKey: String,
        challenge: String,
        signature: String,
    ): DeviceDto

    /** Returns null when the device is absent (HTTP 404). */
    suspend fun getDevice(session: SessionState.SignedIn, deviceId: String): DeviceDto?

    /** Returns false when the device is absent (HTTP 404). */
    suspend fun revokeDevice(session: SessionState.SignedIn, deviceId: String): Boolean
}

/**
 * Production [DeviceIdentityApi] bound to one captured signed-in session. It
 * uses [SessionManager.authorized], so requests never run with another
 * session's token, and it can assert that this exact session object is still
 * the current state before its response is trusted.
 */
class SessionDeviceIdentityApi(
    private val sessionManager: SessionManager,
    private val session: SessionState.SignedIn,
) : DeviceIdentityApi {
    override fun isCurrentSession(session: SessionState.SignedIn): Boolean =
        session === this.session && sessionManager.state.value === this.session

    override suspend fun challenge(
        session: SessionState.SignedIn,
        deviceId: String,
        publicKey: String,
    ): DeviceChallenge = authorized(session) {
        beginDeviceEnrollment(it, DeviceChallengeRequest(deviceId, publicKey), NotRepeatable)
    }.body

    override suspend fun complete(
        session: SessionState.SignedIn,
        deviceId: String,
        publicKey: String,
        challenge: String,
        signature: String,
    ): DeviceDto = authorized(session) {
        completeDeviceEnrollment(
            it,
            DeviceEnrollmentCompletionRequest(deviceId, publicKey, challenge, signature),
            NotRepeatable,
        )
    }.body

    override suspend fun getDevice(session: SessionState.SignedIn, deviceId: String): DeviceDto? =
        try {
            authorized(session) { device(it, deviceId) }.body
        } catch (e: ApiException) {
            if (e.status == 404 || e.code == DeviceIdentityRemoteException.NOT_FOUND) null else throw e
        }

    override suspend fun revokeDevice(session: SessionState.SignedIn, deviceId: String): Boolean =
        try {
            authorized(session) { this.revokeDevice(it, deviceId).noContent() }
            true
        } catch (e: ApiException) {
            if (e.status == 404 || e.code == DeviceIdentityRemoteException.NOT_FOUND) false else throw e
        }

    private suspend fun <T : Any> authorized(
        session: SessionState.SignedIn,
        request: suspend GatewayApi.(String) -> Response<T>,
    ) = try {
        if (!isCurrentSession(session)) throw DeviceIdentityUnauthenticatedException()
        sessionManager.authorized(session, request)
    } catch (e: ApiException) {
        if (!e.isUnauthenticated) throw e
        if (!isCurrentSession(session)) throw DeviceIdentityUnauthenticatedException(status = e.status, cause = e)
        throw e
    } catch (e: DeviceIdentityRemoteException) {
        throw e
    }
}
