package io.github.alexandrkhromov2005.vaultchat.ui.device

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityCorruptException
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityMetadata
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityMismatchException
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityMissingException
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityOperations
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityRemoteException
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityRevocationPendingException
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityState
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityStorageException
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

enum class DeviceIdentityAction { SETUP, RETRY, RECONCILE, FORGET }

enum class DeviceIdentityError {
    NETWORK,
    TIMEOUT,
    UNAVAILABLE,
    RATE_LIMITED,
    KEY_CONFLICT,
    REMOTE_REVOKED,
    REMOTE_MISSING,
    REVOCATION_PENDING,
    CORRUPT_STORAGE,
    STORAGE,
    UNAUTHENTICATED,
    INVALID_RESPONSE,
    GENERIC,
}

enum class DeviceIdentityNotice { REGISTERED, FORGOTTEN, ALREADY_FORGOTTEN }

sealed interface DeviceIdentityUiState {
    data object Loading : DeviceIdentityUiState

    data class Ready(
        val identity: DeviceIdentityMetadata?,
        val busy: DeviceIdentityAction? = null,
        val error: DeviceIdentityError? = null,
        val notice: DeviceIdentityNotice? = null,
        val revocationPending: Boolean = false,
    ) : DeviceIdentityUiState {
        val pending: Boolean
            get() = revocationPending || identity?.state == DeviceIdentityState.REVOCATION_PENDING
    }
}

/**
 * Explicit device-identity operations for the current session. All work runs
 * in the session-scoped [viewModelScope]. Opening the screen starts one
 * reconcile; every other operation requires an explicit action, and there is
 * no background retry or silent key rotation. Failures never clear the local
 * public metadata: the local status is re-read so the UI can keep showing the
 * existing fingerprint.
 */
class DeviceIdentityViewModel(
    private val session: SessionState.SignedIn,
    private val operations: DeviceIdentityOperations,
) : ViewModel() {
    constructor(
        operations: DeviceIdentityOperations,
        session: SessionState.SignedIn,
    ) : this(session, operations)

    private val mutableState = MutableStateFlow<DeviceIdentityUiState>(DeviceIdentityUiState.Loading)
    val state: StateFlow<DeviceIdentityUiState> = mutableState.asStateFlow()

    private var inFlight = false

    init {
        reconcile()
    }

    fun setup() {
        val ready = mutableState.value as? DeviceIdentityUiState.Ready
        if (ready != null && !canSetup(ready)) return
        launchAction(DeviceIdentityAction.SETUP) {
            val result = operations.setup(session)
            DeviceIdentityUiState.Ready(
                identity = result,
                notice = if (result.state == DeviceIdentityState.REGISTERED) DeviceIdentityNotice.REGISTERED else null,
            )
        }
    }

    fun retry() {
        val ready = mutableState.value as? DeviceIdentityUiState.Ready
        if (ready != null && !canRetry(ready)) return
        launchAction(DeviceIdentityAction.RETRY) {
            val result = operations.retry(session)
            DeviceIdentityUiState.Ready(
                identity = result,
                notice = if (result.state == DeviceIdentityState.REGISTERED) DeviceIdentityNotice.REGISTERED else null,
            )
        }
    }

    fun reconcile() {
        val ready = mutableState.value as? DeviceIdentityUiState.Ready
        if (ready != null && !canReconcile(ready)) return
        launchAction(DeviceIdentityAction.RECONCILE) {
            DeviceIdentityUiState.Ready(identity = operations.reconcile(session))
        }
    }

    /** Alias used by the UI for an explicit refresh/reconcile request. */
    fun refresh() = reconcile()

    fun forget() {
        val ready = mutableState.value as? DeviceIdentityUiState.Ready
        if (ready != null && !canForget(ready)) return
        launchAction(DeviceIdentityAction.FORGET) { before ->
            val existed = before?.identity != null || before?.pending == true
            operations.forget(session)
            DeviceIdentityUiState.Ready(
                identity = null,
                notice = if (existed) DeviceIdentityNotice.FORGOTTEN else DeviceIdentityNotice.ALREADY_FORGOTTEN,
            )
        }
    }

    internal fun canSetup(): Boolean =
        (mutableState.value as? DeviceIdentityUiState.Ready)?.let(::canSetup) == true

    private fun canSetup(ready: DeviceIdentityUiState.Ready): Boolean {
        if (ready.pending || ready.error in BLOCKING_SETUP_ERRORS) return false
        return ready.identity?.state != DeviceIdentityState.REGISTERED &&
            ready.identity?.state != DeviceIdentityState.REVOCATION_PENDING
    }

    private fun canRetry(ready: DeviceIdentityUiState.Ready): Boolean =
        canSetup(ready)

    private fun canReconcile(ready: DeviceIdentityUiState.Ready): Boolean {
        if (ready.pending || ready.identity == null) return false
        return ready.error !in BLOCKING_SETUP_ERRORS
    }

    private fun canForget(ready: DeviceIdentityUiState.Ready): Boolean {
        if (ready.error == DeviceIdentityError.CORRUPT_STORAGE) return false
        if (ready.error == DeviceIdentityError.KEY_CONFLICT) return false
        return ready.pending || ready.identity != null
    }

    private fun launchAction(
        action: DeviceIdentityAction,
        block: suspend (DeviceIdentityUiState.Ready?) -> DeviceIdentityUiState.Ready,
    ) {
        if (inFlight) return
        inFlight = true
        val before = mutableState.value as? DeviceIdentityUiState.Ready
        if (before != null) {
            mutableState.value = before.copy(busy = action, error = null, notice = null)
        }
        viewModelScope.launch {
            try {
                mutableState.value = block(before)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val failure = mapDeviceIdentityError(e)
                val fallback = before?.identity ?: (mutableState.value as? DeviceIdentityUiState.Ready)?.identity
                val local = try {
                    operations.status(session)
                } catch (cancel: CancellationException) {
                    throw cancel
                } catch (_: Exception) {
                    fallback
                }
                val pending = failure == DeviceIdentityError.REVOCATION_PENDING ||
                    local?.state == DeviceIdentityState.REVOCATION_PENDING ||
                    (local == null && before?.pending == true)
                mutableState.value = DeviceIdentityUiState.Ready(
                    identity = local ?: fallback,
                    busy = null,
                    error = failure,
                    notice = null,
                    revocationPending = pending,
                )
            } finally {
                inFlight = false
            }
        }
    }

    private companion object {
        val BLOCKING_SETUP_ERRORS = setOf(
            DeviceIdentityError.KEY_CONFLICT,
            DeviceIdentityError.REMOTE_REVOKED,
            DeviceIdentityError.REMOTE_MISSING,
            DeviceIdentityError.CORRUPT_STORAGE,
        )
    }
}

internal fun mapDeviceIdentityError(failure: Throwable): DeviceIdentityError = when (failure) {
    is DeviceIdentityRevocationPendingException -> DeviceIdentityError.REVOCATION_PENDING
    is DeviceIdentityCorruptException -> DeviceIdentityError.CORRUPT_STORAGE
    is DeviceIdentityStorageException -> DeviceIdentityError.STORAGE
    is DeviceIdentityMissingException, is DeviceIdentityMismatchException -> DeviceIdentityError.STORAGE
    is DeviceIdentityRemoteException -> when (failure.code) {
        DeviceIdentityRemoteException.NETWORK -> DeviceIdentityError.NETWORK
        DeviceIdentityRemoteException.TIMEOUT,
        DeviceIdentityRemoteException.REQUEST_TIMEOUT -> DeviceIdentityError.TIMEOUT
        DeviceIdentityRemoteException.UNAVAILABLE -> DeviceIdentityError.UNAVAILABLE
        DeviceIdentityRemoteException.INVALID_RESPONSE -> DeviceIdentityError.INVALID_RESPONSE
        DeviceIdentityRemoteException.ALREADY_EXISTS,
        DeviceIdentityRemoteException.KEY_CONFLICT -> DeviceIdentityError.KEY_CONFLICT
        DeviceIdentityRemoteException.REMOTE_REVOKED -> DeviceIdentityError.REMOTE_REVOKED
        DeviceIdentityRemoteException.REMOTE_MISSING -> DeviceIdentityError.REMOTE_MISSING
        DeviceIdentityRemoteException.REVOCATION_PENDING -> DeviceIdentityError.REVOCATION_PENDING
        DeviceIdentityRemoteException.UNAUTHENTICATED -> DeviceIdentityError.UNAUTHENTICATED
        "rate_limited" -> DeviceIdentityError.RATE_LIMITED
        else -> when {
            failure.status == 401 -> DeviceIdentityError.UNAUTHENTICATED
            failure.status == 429 -> DeviceIdentityError.RATE_LIMITED
            failure.status == 503 || failure.status == 504 -> DeviceIdentityError.UNAVAILABLE
            else -> DeviceIdentityError.GENERIC
        }
    }
    is ApiException -> when (failure.code) {
        ApiException.NETWORK -> DeviceIdentityError.NETWORK
        ApiException.INVALID_RESPONSE -> DeviceIdentityError.INVALID_RESPONSE
        ApiException.STORAGE -> DeviceIdentityError.STORAGE
        else -> when {
            failure.status == 401 -> DeviceIdentityError.UNAUTHENTICATED
            failure.status == 429 -> DeviceIdentityError.RATE_LIMITED
            failure.status == 503 || failure.status == 504 -> DeviceIdentityError.UNAVAILABLE
            else -> DeviceIdentityError.GENERIC
        }
    }
    else -> DeviceIdentityError.GENERIC
}
