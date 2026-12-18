package io.github.alexandrkhromov2005.vaultchat.ui.device

import androidx.lifecycle.ViewModel
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityMetadata
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityOperations
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityState
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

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

/** Behavioral stubs for the Red commit; Green supplies state transitions. */
class DeviceIdentityViewModel(
    private val session: SessionState.SignedIn,
    private val operations: DeviceIdentityOperations,
) : ViewModel() {
    private val mutableState = MutableStateFlow<DeviceIdentityUiState>(DeviceIdentityUiState.Ready(identity = null))
    val state: StateFlow<DeviceIdentityUiState> = mutableState.asStateFlow()

    fun setup(): Unit = throw UnsupportedOperationException("Red: identity setup UI")

    fun retry(): Unit = throw UnsupportedOperationException("Red: identity retry UI")

    fun reconcile(): Unit = throw UnsupportedOperationException("Red: identity reconcile UI")

    fun refresh(): Unit = reconcile()

    fun forget(): Unit = throw UnsupportedOperationException("Red: identity forget UI")

    internal fun canSetup(): Boolean = false
}
