package io.github.alexandrkhromov2005.vaultchat.ui.device

import androidx.compose.runtime.Composable
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityOperations
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState

@Composable
fun DeviceIdentityScreen(
    session: SessionState.SignedIn,
    operations: DeviceIdentityOperations,
    onBack: () -> Unit,
) {
    DeviceIdentityContent(DeviceIdentityUiState.Loading, onBack = onBack)
}

/** Behavioral stub for the Red commit; Green renders the actual screen. */
@Composable
fun DeviceIdentityContent(
    state: DeviceIdentityUiState,
    onSetup: () -> Unit = {},
    onRetry: () -> Unit = {},
    onReconcile: () -> Unit = {},
    onForget: () -> Unit = {},
    onBack: () -> Unit = {},
) = Unit
