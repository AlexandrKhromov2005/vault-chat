package io.github.alexandrkhromov2005.vaultchat.ui.device

import android.content.ComponentName
import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityMetadata
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityState
import io.github.alexandrkhromov2005.vaultchat.ui.theme.VaultChatTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import org.robolectric.Shadows.shadowOf

@RunWith(SharedNativeRobolectricTestRunner::class)
class DeviceIdentityScreenTest {
    private val compose = createComposeRule()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule { base, _ ->
        object : Statement() {
            override fun evaluate() {
                val context = ApplicationProvider.getApplicationContext<Context>()
                shadowOf(context.packageManager).addActivityIfNotPresent(ComponentName(context, ComponentActivity::class.java))
                base.evaluate()
            }
        }
    }.around(compose)

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val server = "https://vault.example"
    private val userId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val deviceId = "44444444-4444-4444-8444-444444444444"
    private val fingerprint = "0123456789abcdef".repeat(4)
    private val groupedFingerprint = fingerprint.chunked(8).joinToString(" ")

    private fun metadata(state: DeviceIdentityState) = DeviceIdentityMetadata(
        server = server,
        userId = userId,
        deviceId = deviceId,
        publicKeyBytes = ByteArray(32) { 0x11 },
        fingerprint = fingerprint,
        state = state,
        enrolledAt = if (state == DeviceIdentityState.LOCAL) null else "2026-12-18T12:00:00Z",
    )

    private fun show(
        state: DeviceIdentityUiState,
        onSetup: () -> Unit = {},
        onRetry: () -> Unit = {},
        onReconcile: () -> Unit = {},
        onForget: () -> Unit = {},
    ) {
        compose.setContent {
            VaultChatTheme {
                DeviceIdentityContent(
                    state = state,
                    onSetup = onSetup,
                    onRetry = onRetry,
                    onReconcile = onReconcile,
                    onForget = onForget,
                )
            }
        }
        compose.waitForIdle()
    }

    private fun shown(resource: Int) {
        compose.onNodeWithText(context.getString(resource)).assertExists()
    }

    @Test
    fun loadingStateExplainsEncryptionIdentityAndShowsNoActions() {
        show(DeviceIdentityUiState.Loading)

        shown(R.string.device_identity_title)
        shown(R.string.device_identity_explanation)
        shown(R.string.device_identity_loading)
        compose.onNodeWithText(context.getString(R.string.device_identity_setup)).assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.device_identity_forget)).assertDoesNotExist()
    }

    @Test
    fun noneStateCreatesTheIdentityOnlyThroughSetup() {
        var setups = 0
        show(DeviceIdentityUiState.Ready(identity = null), onSetup = { setups++ })

        shown(R.string.device_identity_state_none)
        compose.onNodeWithText(context.getString(R.string.device_identity_setup)).performClick()
        compose.waitForIdle()

        assertEquals(1, setups)
        compose.onNodeWithText(context.getString(R.string.device_identity_forget)).assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.device_identity_reconcile)).assertDoesNotExist()
    }

    @Test
    fun localStateShowsGroupedFingerprintRetryReconcileAndConfirmedForget() {
        var retries = 0
        var reconciles = 0
        var forgets = 0
        show(
            DeviceIdentityUiState.Ready(identity = metadata(DeviceIdentityState.LOCAL)),
            onRetry = { retries++ },
            onReconcile = { reconciles++ },
            onForget = { forgets++ },
        )

        shown(R.string.device_identity_state_local)
        compose.onNodeWithText(groupedFingerprint).assertExists()
        compose.onNodeWithText(context.getString(R.string.device_identity_retry_registration)).performClick()
        compose.onNodeWithText(context.getString(R.string.device_identity_reconcile)).performClick()
        compose.waitForIdle()
        assertEquals(1, retries)
        assertEquals(1, reconciles)
        assertEquals(0, forgets)

        compose.onNodeWithText(context.getString(R.string.device_identity_forget)).performClick()
        compose.waitForIdle()
        shown(R.string.device_identity_forget_title)
        assertEquals(0, forgets)
        compose.onNodeWithText(context.getString(R.string.device_identity_forget_confirm)).performClick()
        compose.waitForIdle()
        assertEquals(1, forgets)
    }

    @Test
    fun registeredStateShowsFingerprintReconcileAndForgetWithoutSetup() {
        var reconciles = 0
        var forgets = 0
        show(
            DeviceIdentityUiState.Ready(identity = metadata(DeviceIdentityState.REGISTERED)),
            onReconcile = { reconciles++ },
            onForget = { forgets++ },
        )

        shown(R.string.device_identity_state_registered)
        compose.onNodeWithText(groupedFingerprint).assertExists()
        compose.onNodeWithText(context.getString(R.string.device_identity_setup)).assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.device_identity_retry_registration)).assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.device_identity_reconcile)).performClick()
        compose.waitForIdle()
        assertEquals(1, reconciles)
        assertEquals(0, forgets)
    }

    @Test
    fun revocationPendingShowsPendingRetryAndFingerprintWithoutSetup() {
        var forgets = 0
        show(
            DeviceIdentityUiState.Ready(
                identity = metadata(DeviceIdentityState.REVOCATION_PENDING),
                revocationPending = true,
            ),
            onForget = { forgets++ },
        )

        shown(R.string.device_identity_state_revocation_pending)
        compose.onNodeWithText(groupedFingerprint).assertExists()
        compose.onNodeWithText(context.getString(R.string.device_identity_setup)).assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.device_identity_reconcile)).assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.device_identity_forget_retry)).performClick()
        compose.waitForIdle()
        assertEquals(1, forgets)
    }

    @Test
    fun reconcileErrorKeepsFingerprintVisibleAndShowsError() {
        show(
            DeviceIdentityUiState.Ready(
                identity = metadata(DeviceIdentityState.REGISTERED),
                error = DeviceIdentityError.NETWORK,
            ),
        )

        shown(R.string.device_identity_state_registered)
        shown(R.string.device_identity_error_network)
        compose.onNodeWithText(groupedFingerprint).assertExists()
        compose.onNodeWithText(context.getString(R.string.device_identity_setup)).assertDoesNotExist()
    }

    @Test
    fun keyConflictDisablesConflictingSetupAndForgetActions() {
        show(
            DeviceIdentityUiState.Ready(
                identity = metadata(DeviceIdentityState.REGISTERED),
                error = DeviceIdentityError.KEY_CONFLICT,
            ),
        )

        shown(R.string.device_identity_error_key_conflict)
        compose.onNodeWithText(groupedFingerprint).assertExists()
        compose.onNodeWithText(context.getString(R.string.device_identity_setup)).assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.device_identity_retry_registration)).assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.device_identity_forget)).assertDoesNotExist()
    }

    @Test
    fun busyStateDisablesActionsAndShowsProgressText() {
        show(
            DeviceIdentityUiState.Ready(
                identity = metadata(DeviceIdentityState.LOCAL),
                busy = DeviceIdentityAction.RETRY,
            ),
        )

        shown(R.string.device_identity_busy_retry)
        compose.onNodeWithText(context.getString(R.string.device_identity_retry_registration)).assertIsNotEnabled()
        compose.onNodeWithText(context.getString(R.string.device_identity_forget)).assertIsNotEnabled()
        compose.onNodeWithText(context.getString(R.string.device_identity_reconcile)).assertIsNotEnabled()
    }

    @Test
    fun idleActionsAreEnabled() {
        show(DeviceIdentityUiState.Ready(identity = metadata(DeviceIdentityState.LOCAL)))

        compose.onNodeWithText(context.getString(R.string.device_identity_retry_registration)).assertIsEnabled()
        compose.onNodeWithText(context.getString(R.string.device_identity_forget)).assertIsEnabled()
        compose.onNodeWithText(context.getString(R.string.device_identity_reconcile)).assertIsEnabled()
    }
}
