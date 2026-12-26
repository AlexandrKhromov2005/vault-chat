package io.github.alexandrkhromov2005.vaultchat

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import io.github.alexandrkhromov2005.vaultchat.core.lock.AppLockGate
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import io.github.alexandrkhromov2005.vaultchat.ui.SessionScope
import io.github.alexandrkhromov2005.vaultchat.ui.auth.AuthFlow
import io.github.alexandrkhromov2005.vaultchat.ui.chat.ChatHome
import io.github.alexandrkhromov2005.vaultchat.ui.theme.VaultChatTheme

class MainActivity : ComponentActivity() {
    private lateinit var appLock: AndroidAppLock

    override fun onResume() {
        super.onResume()
        appLock.resume()
    }

    override fun onPause() {
        appLock.pause()
        super.onPause()
    }

    override fun onStop() {
        appLock.stop()
        super.onStop()
    }

    override fun onDestroy() {
        appLock.destroy()
        super.onDestroy()
    }

    // A tapped notification while the app is open.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        openRoomOf(intent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val container = (application as VaultChatApplication).container
        appLock = AndroidAppLock(this) { container.session.state.value }
        // Not again when the activity is recreated with the same intent.
        if (savedInstanceState == null) openRoomOf(intent)
        setContent {
            VaultChatTheme {
                VaultChatRoot(container, appLock)
            }
        }
    }
}

private fun ComponentActivity.openRoomOf(intent: Intent?) {
    intent ?: return
    (application as VaultChatApplication).container.openRoom.tap(
        account = intent.getStringExtra(Notifications.EXTRA_ACCOUNT),
        roomId = intent.getStringExtra(Notifications.EXTRA_ROOM),
    )
}

@Composable
private fun VaultChatRoot(container: AppContainer, appLock: AndroidAppLock) {
    val state by container.session.state.collectAsStateWithLifecycle()
    val snapshot = appLock.snapshot
    val revision = appLock.renderRevision
    SideEffect { appLock.composed(snapshot, revision) }
    val session = state
    if (session is SessionState.SignedIn && !snapshot.allows(session)) {
        SessionScope(key = LockedScope) { AppLockScreen(appLock, session) }
        return
    }
    appLock.error?.let { message ->
        AlertDialog(
            onDismissRequest = appLock::clearError,
            text = { Text(stringResource(message)) },
            confirmButton = { TextButton(onClick = appLock::clearError) { Text(stringResource(android.R.string.ok)) } },
        )
    }
    // Each session state gets its own view models; see SessionScope.
    SessionScope(key = state) {
        when (val current = state) {
            SessionState.Restoring -> Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background))
            is SessionState.SignedOut -> AuthFlow(container, current.reason)
            is SessionState.SignedIn -> ChatHome(
                container, current,
                appLockEnabled = snapshot.enabled,
                toggleAppLock = {
                    appLock.authenticate(current, if (snapshot.enabled) AppLockGate.Action.DISABLE else AppLockGate.Action.ENABLE)
                },
            )
        }
    }
}

private data object LockedScope
