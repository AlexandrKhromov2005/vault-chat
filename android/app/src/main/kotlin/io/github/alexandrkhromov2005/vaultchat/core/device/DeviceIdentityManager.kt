package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceChallenge
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceDto
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import java.util.Base64

/**
 * Explicit device-identity operations against one [EncryptedFileDeviceIdentityStore]
 * and one captured-session [DeviceIdentityApi]. There is no background work or
 * automatic retry: each call is one bounded attempt, and callers retry by
 * invoking [setup], [retry], [reconcile] or [forget] again.
 *
 * The local key and metadata are persisted before any network request. Every
 * operation holds a process-wide fixed-stripe mutex keyed by server/account,
 * so separate managers for the same identity serialize their state changes and
 * challenges. Only public [DeviceIdentityMetadata] (including the fingerprint)
 * is returned; seeds never leave the store's signing methods.
 */
class DeviceIdentityManager(
    private val store: EncryptedFileDeviceIdentityStore,
    private val api: DeviceIdentityApi,
) : DeviceIdentityOperations {
    private val processLock: Mutex
        get() = OPERATION_LOCKS[Math.floorMod(store.operationLockKey.hashCode(), OPERATION_LOCKS.size)]

    /** Local public metadata, or null when this account has no stored identity. */
    suspend fun status(): DeviceIdentityMetadata? = withIdentityLock { store.load() }

    /** Local status, but only for the captured current signed-in session. */
    override suspend fun status(session: SessionState.SignedIn): DeviceIdentityMetadata? = withIdentityLock {
        requireCurrent(session)
        store.load()
    }

    /**
     * Creates and persists a local key if needed, reconciles an existing
     * identity through GET first, and otherwise enrolls with a fresh bounded
     * challenge. Existing local identities always try GET first so a lost
     * complete response is recovered without another challenge.
     */
    override suspend fun setup(session: SessionState.SignedIn): DeviceIdentityMetadata = withIdentityLock {
        requireCurrent(session)
        val existing = store.load()
        val identity = if (existing == null) {
            val created = store.create()
            when (created.state) {
                DeviceIdentityState.REVOCATION_PENDING -> throw DeviceIdentityRevocationPendingException()
                DeviceIdentityState.REGISTERED -> return@withIdentityLock reconcileRegistered(session, created)
                DeviceIdentityState.LOCAL -> return@withIdentityLock enroll(session, created)
            }
        } else {
            existing
        }
        if (identity.state == DeviceIdentityState.REVOCATION_PENDING) {
            throw DeviceIdentityRevocationPendingException()
        }
        val remote = fetchDevice(session, identity)
        if (remote is RemoteDevice.Active) {
            return@withIdentityLock markRegistered(session, identity, remote.enrolledAt)
        }
        if (identity.state == DeviceIdentityState.REGISTERED) {
            throw DeviceIdentityRemoteMissingException()
        }
        enroll(session, identity)
    }

    /** An explicit retry of [setup] with the same local key and device ID. */
    override suspend fun retry(session: SessionState.SignedIn): DeviceIdentityMetadata = setup(session)

    /**
     * Reconciles the stored public metadata with the server through GET.
     * A local identity absent remotely stays local; a registered identity
     * absent remotely fails closed with `remote_missing`. A pending tombstone
     * is returned without network access.
     */
    override suspend fun reconcile(session: SessionState.SignedIn): DeviceIdentityMetadata? = withIdentityLock {
        requireCurrent(session)
        val local = store.load() ?: return@withIdentityLock null
        if (local.state == DeviceIdentityState.REVOCATION_PENDING) return@withIdentityLock local
        when (val remote = fetchDevice(session, local)) {
            RemoteDevice.Missing -> {
                if (local.state == DeviceIdentityState.REGISTERED) throw DeviceIdentityRemoteMissingException()
                return@withIdentityLock local
            }
            is RemoteDevice.Active -> markRegistered(session, local, remote.enrolledAt)
        }
    }

    /**
     * Replaces the stored seed with an authenticated `revocation_pending`
     * tombstone before calling DELETE, treats 404 as already revoked, and
     * removes the local file and key only after a successful response while
     * the captured session is still current. Any failure leaves the pending
     * tombstone and throws [DeviceIdentityRevocationPendingException] for an
     * explicit later retry; a repeat after the tombstone was removed also
     * finishes destroying its orphaned key.
     */
    override suspend fun forget(session: SessionState.SignedIn) {
        withIdentityLock {
            requireCurrent(session)
            val begun = store.beginForget()
            try {
                val pending = when (begun) {
                    BeginForgetResult.None -> {
                        store.completeForgetWithoutFile()
                        return@withIdentityLock
                    }
                    is BeginForgetResult.Pending -> begun.identity
                }
                revokeRemote(session, pending.deviceId)
                requireCurrent(session)
                store.completeForget(pending.deviceId)
            } catch (e: CancellationException) {
                throw e
            } catch (e: DeviceIdentityRemoteException) {
                if (e.code == DeviceIdentityRemoteException.REVOCATION_PENDING) throw e
                throw DeviceIdentityRevocationPendingException(cause = e)
            } catch (e: DeviceIdentityException) {
                if (e is DeviceIdentityRevocationPendingException) throw e
                throw DeviceIdentityRevocationPendingException(cause = e)
            } catch (e: ApiException) {
                throw DeviceIdentityRevocationPendingException(cause = e)
            } catch (e: Exception) {
                throw DeviceIdentityRevocationPendingException(cause = e)
            }
        }
    }

    private suspend fun enroll(
        session: SessionState.SignedIn,
        identity: DeviceIdentityMetadata,
    ): DeviceIdentityMetadata {
        val deviceId = identity.deviceId
        val publicKey = identity.publicKey
        val publicKeyBase64 = encoder.encodeToString(publicKey)
        val challengeResponse = perform(session) {
            api.challenge(session, deviceId, publicKeyBase64)
        }
        val challenge = parseChallenge(challengeResponse)
        val signature = store.signEnrollment(identity.userId, deviceId, publicKey, challenge.bytes)
        val signatureBase64 = encoder.encodeToString(signature)
        val response: DeviceDto = try {
            perform(session) {
                api.complete(
                    session,
                    deviceId,
                    publicKeyBase64,
                    challenge.canonicalBase64,
                    signatureBase64,
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: DeviceIdentityRemoteException) {
            return handleCompleteFailure(session, identity, e)
        } catch (e: DeviceIdentityException) {
            throw e
        }
        val parsed = try {
            val candidate = parseDevice(response)
            if (candidate.deviceId != deviceId || !candidate.publicKey.contentEquals(publicKey)) {
                throw DeviceIdentityInvalidResponseException("device response does not match the local identity")
            }
            candidate
        } catch (e: DeviceIdentityInvalidResponseException) {
            return handleCompleteFailure(session, identity, e)
        }
        if (parsed.revoked) throw DeviceIdentityRemoteRevokedException()
        return markRegistered(session, identity, parsed.enrolledAt)
    }

    private suspend fun handleCompleteFailure(
        session: SessionState.SignedIn,
        identity: DeviceIdentityMetadata,
        failure: DeviceIdentityRemoteException,
    ): DeviceIdentityMetadata {
        if (failure.code == DeviceIdentityRemoteException.ALREADY_EXISTS) {
            throw DeviceIdentityKeyConflictException(cause = failure)
        }
        if (failure.code == DeviceIdentityRemoteException.KEY_CONFLICT) throw failure
        if (!failure.isAmbiguousCompletion()) throw failure
        return when (val remote = fetchDevice(session, identity)) {
            RemoteDevice.Missing -> throw failure
            is RemoteDevice.Active -> markRegistered(session, identity, remote.enrolledAt)
        }
    }

    private suspend fun reconcileRegistered(
        session: SessionState.SignedIn,
        identity: DeviceIdentityMetadata,
    ): DeviceIdentityMetadata = when (val remote = fetchDevice(session, identity)) {
        RemoteDevice.Missing -> throw DeviceIdentityRemoteMissingException()
        is RemoteDevice.Active -> markRegistered(session, identity, remote.enrolledAt)
    }

    private suspend fun fetchDevice(
        session: SessionState.SignedIn,
        identity: DeviceIdentityMetadata,
    ): RemoteDevice {
        val raw = try {
            perform(session) { api.getDevice(session, identity.deviceId) }
        } catch (e: DeviceIdentityRemoteException) {
            if (e.isNotFound()) return RemoteDevice.Missing
            throw e
        }
        if (raw == null) return RemoteDevice.Missing
        val parsed = parseDevice(raw)
        if (parsed.deviceId != identity.deviceId) {
            throw DeviceIdentityInvalidResponseException("device response names another device")
        }
        if (!parsed.publicKey.contentEquals(identity.publicKey)) {
            throw DeviceIdentityKeyConflictException()
        }
        if (parsed.revoked) throw DeviceIdentityRemoteRevokedException()
        return RemoteDevice.Active(parsed.enrolledAt)
    }

    private suspend fun revokeRemote(session: SessionState.SignedIn, deviceId: String): Boolean =
        try {
            perform(session) { api.revokeDevice(session, deviceId) }
        } catch (e: DeviceIdentityRemoteException) {
            if (e.isNotFound()) false else throw e
        }

    private suspend fun markRegistered(
        session: SessionState.SignedIn,
        identity: DeviceIdentityMetadata,
        enrolledAt: String,
    ): DeviceIdentityMetadata {
        requireCurrent(session)
        return store.markRegistered(identity.deviceId, identity.publicKey, enrolledAt)
    }

    private suspend fun <T> perform(
        session: SessionState.SignedIn,
        block: suspend () -> T,
    ): T {
        requireCurrent(session)
        val result = try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: DeviceIdentityRemoteException) {
            requireCurrent(session)
            throw e
        } catch (e: DeviceIdentityException) {
            requireCurrent(session)
            throw e
        } catch (e: ApiException) {
            requireCurrent(session)
            throw e.toRemoteException()
        }
        requireCurrent(session)
        return result
    }

    private fun requireCurrent(session: SessionState.SignedIn) {
        try {
            api.assertCurrentSession(session)
        } catch (e: CancellationException) {
            throw e
        } catch (e: DeviceIdentityException) {
            throw e
        } catch (e: ApiException) {
            throw DeviceIdentityUnauthenticatedException(
                status = e.status.takeIf { it != 0 } ?: 401,
                cause = e,
            )
        }
    }

    private fun parseChallenge(response: DeviceChallenge): ParsedChallenge {
        if (response.audience != DeviceIdentityCrypto.ENROLLMENT_AUDIENCE) {
            throw DeviceIdentityInvalidResponseException("device challenge has an unexpected audience")
        }
        val bytes = decodeStrictBase64(
            response.challenge,
            DeviceIdentityCrypto.CHALLENGE_BYTES,
            "challenge",
        )
        parseTimestamp(response.expiresAt, "challenge expiry")
        return ParsedChallenge(bytes, encoder.encodeToString(bytes))
    }

    private fun parseDevice(response: DeviceDto): ParsedDevice {
        if (!DeviceIdentityCrypto.isCanonicalUuid(response.deviceId)) {
            throw DeviceIdentityInvalidResponseException("device response has an invalid device ID")
        }
        val publicKey = decodeStrictBase64(
            response.publicKey,
            DeviceIdentityCrypto.PUBLIC_KEY_BYTES,
            "public key",
        )
        if (response.algorithm != DeviceIdentityCrypto.ALGORITHM) {
            throw DeviceIdentityInvalidResponseException("device response has an unexpected algorithm")
        }
        val enrolledAt = parseTimestamp(response.enrolledAt, "enrolled_at")
        val revokedAt = response.revokedAt
        if (revokedAt != null) parseTimestamp(revokedAt, "revoked_at")
        return ParsedDevice(
            deviceId = response.deviceId,
            publicKey = publicKey,
            enrolledAt = enrolledAt,
            revoked = revokedAt != null,
        )
    }

    private fun parseTimestamp(value: String, field: String): String {
        if (value.isEmpty() || value.length > MAX_TIMESTAMP_CHARS) {
            throw DeviceIdentityInvalidResponseException("invalid device identity $field")
        }
        try {
            OffsetDateTime.parse(value)
        } catch (e: DateTimeParseException) {
            throw DeviceIdentityInvalidResponseException("invalid device identity $field", e)
        }
        return value
    }

    private fun decodeStrictBase64(value: String, expectedBytes: Int, field: String): ByteArray {
        if (value.isEmpty() || value.length % 4 != 0) {
            throw DeviceIdentityInvalidResponseException("invalid device identity $field")
        }
        for (character in value) {
            if (!(character in 'A'..'Z' || character in 'a'..'z' || character in '0'..'9' ||
                    character == '+' || character == '/' || character == '=')
            ) {
                throw DeviceIdentityInvalidResponseException("invalid device identity $field")
            }
        }
        val padding = when {
            value.endsWith("==") -> 2
            value.endsWith('=') -> 1
            else -> 0
        }
        if (padding == 0) {
            if ('=' in value) throw DeviceIdentityInvalidResponseException("invalid device identity $field")
        } else if ('=' in value.substring(0, value.length - padding)) {
            throw DeviceIdentityInvalidResponseException("invalid device identity $field")
        }
        val decoded = try {
            Base64.getDecoder().decode(value)
        } catch (e: IllegalArgumentException) {
            throw DeviceIdentityInvalidResponseException("invalid device identity $field", e)
        }
        if (decoded.size != expectedBytes || encoder.encodeToString(decoded) != value) {
            throw DeviceIdentityInvalidResponseException("invalid device identity $field")
        }
        return decoded
    }

    private suspend fun <T> withIdentityLock(block: suspend () -> T): T = processLock.withLock { block() }

    private fun ApiException.toRemoteException(): DeviceIdentityRemoteException =
        DeviceIdentityRemoteException(
            code = remoteCode(),
            message = message ?: remoteCode(),
            status = status,
            retryAfterSeconds = retryAfterSeconds,
            cause = this,
        )

    private fun ApiException.remoteCode(): String {
        val candidate = code
        return if (candidate.isNotEmpty() && candidate.length <= MAX_ERROR_CODE_CHARS &&
            candidate.all { it in 'a'..'z' || it in '0'..'9' || it == '_' }
        ) {
            candidate
        } else {
            DeviceIdentityRemoteException.HTTP_ERROR
        }
    }

    private fun DeviceIdentityRemoteException.isNotFound(): Boolean =
        status == 404 || code == DeviceIdentityRemoteException.NOT_FOUND

    private fun DeviceIdentityRemoteException.isAmbiguousCompletion(): Boolean =
        code in AMBIGUOUS_COMPLETION_CODES || status in 500..599

    private sealed interface RemoteDevice {
        data object Missing : RemoteDevice
        data class Active(val enrolledAt: String) : RemoteDevice
    }

    private class ParsedChallenge(val bytes: ByteArray, val canonicalBase64: String)

    private class ParsedDevice(
        val deviceId: String,
        val publicKey: ByteArray,
        val enrolledAt: String,
        val revoked: Boolean,
    )

    private companion object {
        const val MAX_TIMESTAMP_CHARS = 64
        const val MAX_ERROR_CODE_CHARS = 64
        const val OPERATION_LOCK_STRIPES = 64
        val OPERATION_LOCKS = Array(OPERATION_LOCK_STRIPES) { Mutex() }
        val encoder: Base64.Encoder = Base64.getEncoder()
        val AMBIGUOUS_COMPLETION_CODES = setOf(
            DeviceIdentityRemoteException.NETWORK,
            DeviceIdentityRemoteException.TIMEOUT,
            DeviceIdentityRemoteException.REQUEST_TIMEOUT,
            DeviceIdentityRemoteException.UNAVAILABLE,
            DeviceIdentityRemoteException.INTERNAL,
            DeviceIdentityRemoteException.INVALID_RESPONSE,
            DeviceIdentityRemoteException.FAILED_PRECONDITION,
            DeviceIdentityRemoteException.HTTP_ERROR,
        )
    }
}
