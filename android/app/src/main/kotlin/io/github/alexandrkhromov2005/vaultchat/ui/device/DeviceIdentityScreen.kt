package io.github.alexandrkhromov2005.vaultchat.ui.device

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityOperations
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityState
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceIdentityScreen(
    session: SessionState.SignedIn,
    operations: DeviceIdentityOperations,
    onBack: () -> Unit,
) {
    val model = viewModel { DeviceIdentityViewModel(session, operations) }
    val state by model.state.collectAsStateWithLifecycle()
    DeviceIdentityContent(
        state = state,
        onSetup = model::setup,
        onRetry = model::retry,
        onReconcile = model::reconcile,
        onForget = model::forget,
        onBack = onBack,
    )
}

/**
 * Stateless device-identity screen content. The caller supplies the state and
 * explicit callbacks; the only local UI state is the forget confirmation
 * dialog. No operation runs automatically from here.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceIdentityContent(
    state: DeviceIdentityUiState,
    onSetup: () -> Unit = {},
    onRetry: () -> Unit = {},
    onReconcile: () -> Unit = {},
    onForget: () -> Unit = {},
    onBack: () -> Unit = {},
) {
    var confirmForget by remember { mutableStateOf(false) }
    val ready = state as? DeviceIdentityUiState.Ready
    val identity = ready?.identity
    val pending = ready?.pending == true
    val busy = ready?.busy
    val loading = state is DeviceIdentityUiState.Loading
    val error = ready?.error
    val conflict = error == DeviceIdentityError.KEY_CONFLICT
    val corrupt = error == DeviceIdentityError.CORRUPT_STORAGE
    val removedRemotely = error == DeviceIdentityError.REMOTE_REVOKED ||
        error == DeviceIdentityError.REMOTE_MISSING
    val canAttempt = !pending && !conflict && !corrupt && !removedRemotely &&
        identity?.state != DeviceIdentityState.REGISTERED
    val showPrimary = !loading && canAttempt && (identity == null || identity.state == DeviceIdentityState.LOCAL)
    val showReconcile = !loading && identity != null && !pending && !conflict && !corrupt && !removedRemotely
    val showForget = !loading && !conflict && !corrupt && (pending || identity != null)

    val statusText = when {
        loading -> R.string.device_identity_loading
        busy == DeviceIdentityAction.SETUP -> R.string.device_identity_busy_setup
        busy == DeviceIdentityAction.RETRY -> R.string.device_identity_busy_retry
        busy == DeviceIdentityAction.RECONCILE -> R.string.device_identity_busy_reconcile
        busy == DeviceIdentityAction.FORGET -> R.string.device_identity_busy_forget
        pending -> R.string.device_identity_state_revocation_pending
        identity == null -> R.string.device_identity_state_none
        identity.state == DeviceIdentityState.LOCAL -> R.string.device_identity_state_local
        identity.state == DeviceIdentityState.REGISTERED -> R.string.device_identity_state_registered
        else -> R.string.device_identity_state_revocation_pending
    }

    val primaryText = when {
        identity == null -> if (error == null) R.string.device_identity_setup else R.string.device_identity_retry
        else -> R.string.device_identity_retry_registration
    }
    val primaryAction = if (identity == null && error == null) onSetup else onRetry
    val forgetText = when {
        pending -> R.string.device_identity_forget_retry
        removedRemotely -> R.string.device_identity_forget_remote
        else -> R.string.device_identity_forget
    }
    val errorText = error?.takeUnless { pending && it == DeviceIdentityError.REVOCATION_PENDING }
    val noticeText = ready?.notice?.takeIf { error == null && busy == null }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(painterResource(R.drawable.ic_arrow_back), contentDescription = stringResource(R.string.back))
                    }
                },
                title = { Text(stringResource(R.string.device_identity_title)) },
            )
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(R.string.device_identity_explanation),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (loading || busy != null) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            Text(
                stringResource(statusText),
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            )
            if (identity != null) {
                Text(
                    stringResource(R.string.device_identity_fingerprint_label),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                SelectionContainer {
                    Text(
                        groupedDeviceIdentityFingerprint(identity.fingerprint),
                        style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    )
                }
            }
            errorText?.let { failure ->
                Text(
                    stringResource(deviceIdentityErrorResource(failure)),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            noticeText?.let { notice ->
                Text(
                    stringResource(deviceIdentityNoticeResource(notice)),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            if (showPrimary) {
                Button(
                    onClick = primaryAction,
                    enabled = busy == null,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(primaryText))
                }
            }
            if (showReconcile) {
                OutlinedButton(
                    onClick = onReconcile,
                    enabled = busy == null,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.device_identity_reconcile))
                }
            }
            if (showForget) {
                TextButton(
                    onClick = {
                        if (pending) onForget() else confirmForget = true
                    },
                    enabled = busy == null,
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(forgetText))
                }
            }
        }
    }

    if (confirmForget && showForget && !pending) {
        AlertDialog(
            onDismissRequest = { confirmForget = false },
            title = { Text(stringResource(R.string.device_identity_forget_title)) },
            text = { Text(stringResource(R.string.device_identity_forget_text)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmForget = false
                    onForget()
                }) {
                    Text(stringResource(R.string.device_identity_forget_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmForget = false }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }
}

internal fun groupedDeviceIdentityFingerprint(fingerprint: String): String =
    fingerprint.chunked(8).joinToString(" ")

@StringRes
internal fun deviceIdentityNoticeResource(notice: DeviceIdentityNotice): Int = when (notice) {
    DeviceIdentityNotice.REGISTERED -> R.string.device_identity_notice_registered
    DeviceIdentityNotice.FORGOTTEN -> R.string.device_identity_notice_forgotten
    DeviceIdentityNotice.ALREADY_FORGOTTEN -> R.string.device_identity_notice_already_forgotten
}

@StringRes
internal fun deviceIdentityErrorResource(error: DeviceIdentityError): Int = when (error) {
    DeviceIdentityError.NETWORK -> R.string.device_identity_error_network
    DeviceIdentityError.TIMEOUT -> R.string.device_identity_error_timeout
    DeviceIdentityError.UNAVAILABLE -> R.string.device_identity_error_unavailable
    DeviceIdentityError.RATE_LIMITED -> R.string.device_identity_error_rate_limited
    DeviceIdentityError.KEY_CONFLICT -> R.string.device_identity_error_key_conflict
    DeviceIdentityError.REMOTE_REVOKED -> R.string.device_identity_error_remote_revoked
    DeviceIdentityError.REMOTE_MISSING -> R.string.device_identity_error_remote_missing
    DeviceIdentityError.REVOCATION_PENDING -> R.string.device_identity_error_revocation_pending
    DeviceIdentityError.CORRUPT_STORAGE -> R.string.device_identity_error_corrupt_storage
    DeviceIdentityError.STORAGE -> R.string.device_identity_error_storage
    DeviceIdentityError.UNAUTHENTICATED -> R.string.device_identity_error_unauthenticated
    DeviceIdentityError.INVALID_RESPONSE -> R.string.device_identity_error_invalid_response
    DeviceIdentityError.GENERIC -> R.string.device_identity_error_generic
}
