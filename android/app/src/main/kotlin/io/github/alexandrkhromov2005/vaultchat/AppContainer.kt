package io.github.alexandrkhromov2005.vaultchat

import android.content.Context
import android.os.SystemClock
import androidx.core.content.edit
import io.github.alexandrkhromov2005.vaultchat.core.calls.CallMedia
import io.github.alexandrkhromov2005.vaultchat.core.calls.WebRtcCallMedia
import io.github.alexandrkhromov2005.vaultchat.core.chat.ChatSessionDeps
import io.github.alexandrkhromov2005.vaultchat.core.chat.ChatSessions
import io.github.alexandrkhromov2005.vaultchat.core.chat.NoticeBoard
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDatabases
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityManager
import io.github.alexandrkhromov2005.vaultchat.core.device.trustForSession
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityOperations
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityStorage
import io.github.alexandrkhromov2005.vaultchat.core.device.SessionDeviceIdentityApi
import io.github.alexandrkhromov2005.vaultchat.core.net.Gateway
import io.github.alexandrkhromov2005.vaultchat.core.net.GatewayApi
import io.github.alexandrkhromov2005.vaultchat.core.session.AccessGrant
import io.github.alexandrkhromov2005.vaultchat.core.session.AccountSessionRegistry
import io.github.alexandrkhromov2005.vaultchat.core.session.EncryptedAccountIndexStore
import io.github.alexandrkhromov2005.vaultchat.core.session.ScopedSessionStore
import io.github.alexandrkhromov2005.vaultchat.core.session.EncryptedFileSessionStore
import io.github.alexandrkhromov2005.vaultchat.core.session.KeystoreSessionCipher
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionStore
import io.github.alexandrkhromov2005.vaultchat.core.system.AppForeground
import io.github.alexandrkhromov2005.vaultchat.core.system.NetworkMonitor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.StateFlow
import okhttp3.OkHttpClient
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import retrofit2.Response
import java.io.File
import java.util.concurrent.TimeUnit

/** The app's long-lived objects, built once per process on the main thread. */
class AppContainer(
    private val context: Context,
    // noBackupFilesDir is never included in backups.
    sessionStore: SessionStore? = null,
) {

    /** Work that must outlive a screen, such as ending a session on the server. */
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    // Gateway answers within its 10 s request budget; the margin covers a
    // slow mobile network. The forced-relay emulator fixture uses a larger
    // budget because software CPU emulation can stall an otherwise local call.
    private val http = OkHttpClient.Builder()
        .connectTimeout(if (BuildConfig.CALLS_FORCE_RELAY) 30 else 10, TimeUnit.SECONDS)
        .readTimeout(if (BuildConfig.CALLS_FORCE_RELAY) 120 else 20, TimeUnit.SECONDS)
        .writeTimeout(if (BuildConfig.CALLS_FORCE_RELAY) 120 else 20, TimeUnit.SECONDS)
        .callTimeout(if (BuildConfig.CALLS_FORCE_RELAY) 120 else 30, TimeUnit.SECONDS)
        .build()

    val allowLocalCleartext: Boolean = BuildConfig.DEBUG

    val gateway = Gateway(http)

    private val registry = if (sessionStore == null) AccountSessionRegistry(
        EncryptedAccountIndexStore(File(context.noBackupFilesDir, EncryptedAccountIndexStore.FILE_NAME),
            KeystoreSessionCipher(EncryptedAccountIndexStore.KEY_ALIAS), allowLocalCleartext),
        open = { scope -> ScopedSessionStore.encrypted(context.noBackupFilesDir, scope, ::KeystoreSessionCipher) },
        allowLocalCleartext = allowLocalCleartext,
    ) else null

    val session = SessionManager(
        store = sessionStore ?: EncryptedFileSessionStore(File(context.noBackupFilesDir, "session.bin"), KeystoreSessionCipher()),
        gateway = gateway,
        allowLocalCleartext = allowLocalCleartext,
        now = System::currentTimeMillis,
        // Runs in deep sleep too, unlike System.nanoTime on Android.
        elapsed = SystemClock::elapsedRealtime,
        registry = registry,
    )

    val settings = Settings(context)

    val updates = Updates(http, settings)

    private val foreground = AppForeground()
    private val networkMonitor = NetworkMonitor(context)

    /** A room to open, from a tapped notification; ChatHome consumes it. */
    val openRoom = PendingRooms(session.state)

    val chats = ChatSessions(ChatDatabases(context), object : ChatSessionDeps {
        override val foreground: StateFlow<Boolean> = this@AppContainer.foreground.visible
        override val network: StateFlow<Any?> = networkMonitor.network
        override val elapsed: () -> Long = SystemClock::elapsedRealtime

        override suspend fun <T : Any> send(session: SessionState.SignedIn, request: suspend GatewayApi.(String) -> Response<T>): T =
            this@AppContainer.session.authorized(session, request).body

        override suspend fun <T : Any> transfer(session: SessionState.SignedIn, request: suspend GatewayApi.(String) -> Response<T>): T =
            this@AppContainer.session.transfer(session, request).body

        override suspend fun grant(session: SessionState.SignedIn, minValidityMs: Long): AccessGrant =
            this@AppContainer.session.accessGrant(session, minValidityMs)

        override suspend fun renew(session: SessionState.SignedIn, rejected: String): AccessGrant =
            this@AppContainer.session.renewAccess(session, rejected)

        override fun openSocket(session: SessionState.SignedIn, listener: WebSocketListener): WebSocket =
            gateway.webSocket(session.server, listener)

        override fun newCallMedia(): CallMedia = WebRtcCallMedia(context)

        override fun callForeground(active: Boolean) {
            if (active) CallForegroundService.start(context) else CallForegroundService.stop(context)
        }

        override fun scheduleBackgroundSend() {
            OutboxWorker.schedule(context)
        }

        override val notices: NoticeBoard = SystemNoticeBoard(context)

        override fun accountEnded() {
            Notifications.cancelAll(context)
            openRoom.clear()
        }
    }, appScope, retainedNames = { session.retainedAccounts.value?.map { ChatDatabases.fileName(it.server, it.userId) }?.toSet() }).also { it.follow(session.state) }

    val push = Push(context, session, settings, appScope)

    fun deviceTrust(session: SessionState.SignedIn, subject: String = session.userId) =
        trustForSession(context, this.session, session, subject)

    /**
     * Device-identity operations bound to this exact signed-in session. The
     * per-account store is keyed by the canonical server and user ID, while
     * [SessionDeviceIdentityApi] rejects any request once this session object
     * is no longer current.
     */
    fun deviceIdentity(session: SessionState.SignedIn): DeviceIdentityOperations {
        val store = DeviceIdentityStorage.forAccount(context, session.server.toString(), session.userId)
        return DeviceIdentityManager(store, SessionDeviceIdentityApi(this.session, session))
    }
}

/** Preferences that are not secret. */
class Settings(context: Context) {
    private val preferences = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var lastServer: String?
        get() = preferences.getString(KEY_LAST_SERVER, null)
        set(value) = preferences.edit { putString(KEY_LAST_SERVER, value) }

    /** Non-secret, versioned saved server catalogue. */
    internal var serverProfilesJson: String?
        get() = preferences.getString(KEY_SERVER_PROFILES, null)
        set(value) = preferences.edit { putString(KEY_SERVER_PROFILES, value) }

    /** Whether the app asked for the notification permission once. */
    var notificationsAsked: Boolean
        get() = preferences.getBoolean(KEY_NOTIFICATIONS_ASKED, false)
        set(value) = preferences.edit { putBoolean(KEY_NOTIFICATIONS_ASKED, value) }

    /** Whether FCM's token of this installation may still be bound to a login on the server. */
    var pushTokenBound: Boolean
        get() = preferences.getBoolean(KEY_PUSH_TOKEN_BOUND, false)
        set(value) = preferences.edit { putBoolean(KEY_PUSH_TOKEN_BOUND, value) }

    /** The hashed exact account scope of the FCM token, if known. */
    internal val pushTokenScope: String?
        get() = preferences.getString(KEY_PUSH_TOKEN_SCOPE, null)

    internal val pushTokenFingerprint: String?
        get() = preferences.getString(KEY_PUSH_TOKEN_FINGERPRINT, null)

    internal fun markPushBound(scope: String, fingerprint: String): Boolean = preferences.edit()
        .putBoolean(KEY_PUSH_TOKEN_BOUND, true)
        .putString(KEY_PUSH_TOKEN_SCOPE, scope)
        .putString(KEY_PUSH_TOKEN_FINGERPRINT, fingerprint)
        .commit()

    internal fun clearPushBinding(): Boolean = preferences.edit()
        .putBoolean(KEY_PUSH_TOKEN_BOUND, false)
        // Keep only the prior scope/fingerprint to reject accidental token reuse.
        .commit()

    /** When GitHub was last asked for a newer release (Updates), and what it had. */
    var updateCheckedAt: Long
        get() = preferences.getLong(KEY_UPDATE_CHECKED_AT, 0)
        set(value) = preferences.edit { putLong(KEY_UPDATE_CHECKED_AT, value) }

    var updateVersion: String?
        get() = preferences.getString(KEY_UPDATE_VERSION, null)
        set(value) = preferences.edit { putString(KEY_UPDATE_VERSION, value) }

    var updatePage: String?
        get() = preferences.getString(KEY_UPDATE_PAGE, null)
        set(value) = preferences.edit { putString(KEY_UPDATE_PAGE, value) }

    private companion object {
        const val KEY_PUSH_TOKEN_BOUND = "push_token_bound"
        const val KEY_PUSH_TOKEN_SCOPE = "push_token_scope"
        const val KEY_PUSH_TOKEN_FINGERPRINT = "push_token_fingerprint"
        const val KEY_UPDATE_CHECKED_AT = "update_checked_at"
        const val KEY_UPDATE_VERSION = "update_version"
        const val KEY_UPDATE_PAGE = "update_page"
        const val KEY_LAST_SERVER = "last_server"
        const val KEY_SERVER_PROFILES = "server_profiles_v1"
        const val KEY_NOTIFICATIONS_ASKED = "notifications_asked"
    }
}
