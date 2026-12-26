package io.github.alexandrkhromov2005.vaultchat

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.provider.Settings
import android.view.View
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.alexandrkhromov2005.vaultchat.core.lock.AppLockGate
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.util.UUID

/** Native device authentication; no PIN, password or biometric data owned by the app. */
internal class AndroidAppLock(
    private val activity: ComponentActivity,
    private val currentSession: () -> SessionState,
) {
    private val gate = AppLockGate(AppLockSettings.enabled(activity))
    private var signal: CancellationSignal? = null
    private var credentialAttempt by mutableStateOf<AppLockGate.Attempt?>(null)
    val canAuthenticate: Boolean get() = !snapshot.authenticating && credentialAttempt == null
    private val keyguard get() = activity.getSystemService(KeyguardManager::class.java)
    var snapshot by mutableStateOf(gate.snapshot())
        private set
    var error by mutableStateOf<Int?>(null)
        private set
    // A pause/resume can complete before the next Compose frame and return
    // to the same snapshot. A distinct revision ensures a new SideEffect.
    var renderRevision by mutableLongStateOf(0L)
        private set

    // A recreated Activity cannot receive an earlier Activity instance's
    // legacy credential result under a reused launcher key.
    private val credentials = activity.activityResultRegistry.register(
        "vault-app-lock-${UUID.randomUUID()}", activity, ActivityResultContracts.StartActivityForResult(),
    ) {
        val attempt = credentialAttempt ?: return@register
        credentialAttempt = null
        finish(attempt, it.resultCode == Activity.RESULT_OK)
    }

    private val preferences = activity.getSharedPreferences("settings", Context.MODE_PRIVATE)
    private var settingWrite = false
    private val preferenceObserver = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
        // Our own authenticated setting change is applied by gate.finish.
        // Another Activity cannot retain a previous opt-out or unlock state.
        if (!settingWrite && (key == AppLockSettings.KEY || key == null)) reconcilePreference()
    }

    init {
        preferences.registerOnSharedPreferenceChangeListener(preferenceObserver)
        updateWindow()
    }

    private fun reconcilePreference() {
        val enabled = AppLockSettings.enabled(activity)
        if (enabled == snapshot.enabled) return
        if (enabled) content()?.visibility = View.INVISIBLE
        gate.reconcilePreference(enabled)
        signal?.cancel()
        signal = null
        // The legacy OS Activity may still return. Keep its slot reserved
        // until that callback; never reassign a stale RESULT_OK to a new attempt.
        publish()
    }

    fun resume() {
        reconcilePreference()
        if (!keyguard.isDeviceSecure) gate.invalidateUnlock()
        accept(gate.resume(secureSession(), ::save))
    }

    fun pause() {
        reconcilePreference()
        if (snapshot.enabled) content()?.visibility = View.INVISIBLE
        gate.pause()
        publish()
    }

    fun stop() {
        gate.stop()
        signal?.cancel()
        signal = null
        publish()
    }

    fun destroy() {
        preferences.unregisterOnSharedPreferenceChangeListener(preferenceObserver)
        gate.destroy()
        signal?.cancel()
        credentialAttempt = null
    }

    private fun content(): View? = activity.window.decorView.findViewById(android.R.id.content)

    /** Reveal only after newest state is composed; never reveal stale chat after resume. */
    fun composed(rendered: AppLockGate.Snapshot, revision: Long) {
        if (revision != renderRevision || rendered != snapshot ||
            (rendered.enabled && !rendered.resumed)
        ) return
        if (rendered.enabled && rendered.unlockedSession != null &&
            rendered.unlockedSession !== secureSession()
        ) return
        content()?.visibility = View.VISIBLE
    }

    fun authenticate(session: SessionState.SignedIn, action: AppLockGate.Action) {
        error = null
        if (currentSession() !== session || !keyguard.isDeviceSecure) {
            error = R.string.app_lock_device_security_required
            return
        }
        val legacy = Build.VERSION.SDK_INT < 30
        // An invalidated legacy attempt may still have an in-flight result.
        if (legacy && credentialAttempt != null) return
        val attempt = gate.begin(session, action, legacy) ?: return
        publish()
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                val cancel = CancellationSignal()
                signal = cancel
                BiometricPrompt.Builder(activity)
                    .setTitle(activity.getString(R.string.app_lock_prompt_title))
                    .setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                    )
                    .build()
                    .authenticate(cancel, activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            if (signal === cancel) signal = null
                            finish(attempt, true)
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            if (signal === cancel) signal = null
                            finish(attempt, false)
                        }
                    })
            } else {
                @Suppress("DEPRECATION")
                val intent = keyguard.createConfirmDeviceCredentialIntent(
                    activity.getString(R.string.app_lock_prompt_title), null,
                )
                if (intent == null) {
                    finish(attempt, false)
                    return
                }
                credentialAttempt = attempt
                credentials.launch(intent)
            }
        } catch (_: RuntimeException) {
            credentialAttempt = null
            signal?.cancel()
            signal = null
            finish(attempt, false)
        }
    }

    fun clearError() { error = null }

    fun securitySettings() {
        try {
            activity.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
        } catch (_: RuntimeException) {
            error = R.string.app_lock_device_security_required
        }
    }

    private fun secureSession(): SessionState.SignedIn? =
        if (keyguard.isDeviceSecure) currentSession() as? SessionState.SignedIn else null

    private fun save(enabled: Boolean): Boolean {
        settingWrite = true
        return try {
            AppLockSettings.save(activity, enabled)
        } finally {
            settingWrite = false
        }
    }

    private fun finish(attempt: AppLockGate.Attempt, success: Boolean) {
        accept(gate.finish(attempt, secureSession(), success, ::save))
    }

    private fun accept(result: AppLockGate.Result) {
        when (result) {
            AppLockGate.Result.FAILED -> error = R.string.app_lock_auth_failed
            AppLockGate.Result.STORAGE_FAILURE -> error = R.string.app_lock_storage_failed
            AppLockGate.Result.OK -> error = null
            else -> Unit
        }
        publish()
    }

    private fun publish() {
        snapshot = gate.snapshot()
        renderRevision++
        updateWindow()
    }

    private fun updateWindow() {
        if (snapshot.enabled) activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}

@Composable
internal fun AppLockScreen(lock: AndroidAppLock, session: SessionState.SignedIn) {
    Column(
        Modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(stringResource(R.string.app_lock_locked), style = MaterialTheme.typography.headlineSmall)
        Text(stringResource(R.string.app_lock_explainer), Modifier.padding(vertical = 12.dp))
        Button(
            enabled = lock.canAuthenticate,
            onClick = { lock.authenticate(session, AppLockGate.Action.UNLOCK) },
        ) { Text(stringResource(R.string.app_lock_unlock)) }
        lock.error?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
        TextButton(onClick = lock::securitySettings) { Text(stringResource(R.string.app_lock_device_settings)) }
    }
}
