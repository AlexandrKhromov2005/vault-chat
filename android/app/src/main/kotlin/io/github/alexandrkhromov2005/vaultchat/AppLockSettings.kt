package io.github.alexandrkhromov2005.vaultchat

import android.content.Context

/** Device-local, installation-wide opt-in. No password or biometric data. */
internal object AppLockSettings {
    // All message notification posting and opt-in changes share this monitor:
    // an old detailed preview cannot race with enabling the lock.
    val notificationGuard = Any()
    const val KEY = "local_app_lock"
    private var forceRedaction = false

    fun enabled(context: Context): Boolean = synchronized(notificationGuard) {
        forceRedaction || try {
            context.getSharedPreferences("settings", Context.MODE_PRIVATE).getBoolean(KEY, false)
        } catch (_: RuntimeException) {
            true
        }
    }

    fun save(context: Context, enabled: Boolean): Boolean = synchronized(notificationGuard) {
        // Preserve redaction after any failure, including when disabling.
        forceRedaction = true
        try {
            val preferences = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            if (enabled) {
                // Clear previous detailed previews before persisting opt-in,
                // while posting remains blocked by notificationGuard.
                for (room in Notifications.shownRooms(context)) Notifications.cancel(context, room)
                if (!preferences.edit().putBoolean(KEY, true).commit()) return@synchronized false
            } else if (!preferences.edit().putBoolean(KEY, false).commit()) {
                // SharedPreferences changes memory even when disk write fails.
                preferences.edit().putBoolean(KEY, true).commit()
                return@synchronized false
            }
            forceRedaction = false
            true
        } catch (_: RuntimeException) {
            false
        }
    }
}
