package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.content.ComponentName
import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.performClick
import androidx.compose.runtime.mutableStateOf
import org.junit.Assert.assertEquals
import androidx.compose.ui.test.onNodeWithText
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.calls.CallConnection
import io.github.alexandrkhromov2005.vaultchat.core.calls.CallRole
import io.github.alexandrkhromov2005.vaultchat.core.calls.CallView
import io.github.alexandrkhromov2005.vaultchat.ui.theme.VaultChatTheme
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import org.robolectric.Shadows.shadowOf

@RunWith(SharedNativeRobolectricTestRunner::class)
class CallPanelTest {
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

    private fun show(view: CallView) {
        compose.setContent { VaultChatTheme { CallStatus(view) } }
        compose.waitForIdle()
    }

    private fun view(state: String, connection: CallConnection = CallConnection.UNKNOWN) = CallView(
        callId = "call-1", roomId = "room-1", state = state, role = CallRole.CALLER,
        owned = true, remote = state == "active", connection = connection,
    )

    private fun shown(resource: Int) {
        compose.onNodeWithText(context.getString(resource)).assertExists()
    }

    @Test
    fun muteControlReflectsMediaStateAndUsesCurrentCallId() {
        val state = mutableStateOf(view("active"))
        val actions = mutableListOf<Pair<String, Boolean>>()
        compose.setContent {
            VaultChatTheme { MicrophoneButton(state.value) { id, muted -> actions += id to muted } }
        }
        compose.onNodeWithText(context.getString(R.string.call_microphone_unavailable)).assertIsNotEnabled()
        compose.runOnIdle { state.value = state.value.copy(microphoneMuted = false) }
        compose.onNodeWithText(context.getString(R.string.call_microphone_mute)).performClick()
        compose.runOnIdle {
            assertEquals(listOf("call-1" to true), actions)
            state.value = state.value.copy(microphoneMuted = true)
        }
        compose.onNodeWithText(context.getString(R.string.call_microphone_unmute)).performClick()
        compose.runOnIdle {
            assertEquals(listOf("call-1" to true, "call-1" to false), actions)
            state.value = state.value.copy(microphoneMuted = null, microphoneError = true)
        }
        // If WebRTC cannot confirm its state, only a new mute request is offered.
        compose.onNodeWithText(context.getString(R.string.call_microphone_mute)).performClick()
        compose.runOnIdle { assertEquals(listOf("call-1" to true, "call-1" to false, "call-1" to true), actions) }
    }

    @Test
    fun ringingExplainsThatInvitationWasDelivered() {
        show(view("ringing"))

        shown(R.string.call_detail_ringing_caller)
        compose.onNodeWithText(context.getString(R.string.call_progress, 2)).assertExists()
    }

    @Test
    fun activeCallShowsAudioAndRelayTransport() {
        show(view("active", CallConnection.RELAY))

        shown(R.string.call_detail_active)
        shown(R.string.call_connection_relay)
        compose.onNodeWithText(context.getString(R.string.call_progress, 4)).assertExists()
    }

    @Test
    fun interruptedCallShowsRecoveryInsteadOfClaimingHealthyMedia() {
        show(view("connecting", CallConnection.RECOVERING))

        shown(R.string.call_connection_recovering)
        compose.onNodeWithText(context.getString(R.string.call_progress, 3)).assertExists()
    }
}
