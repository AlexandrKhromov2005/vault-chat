package io.github.alexandrkhromov2005.vaultchat.core.lock

/**
 * In-memory authorization for the local UI, not the server session. Each
 * Activity instance starts locked when enabled; neither unlock nor pending
 * credentials are saved in instance state or preferences.
 *
 * The exact session object and exact attempt object must still be current
 * when a platform authentication succeeds. All methods run on the main thread.
 */
internal class AppLockGate(initiallyEnabled: Boolean) {
    enum class Action { UNLOCK, ENABLE, DISABLE }
    enum class Result { IGNORE, FAILED, DEFERRED, OK, STORAGE_FAILURE }

    class Attempt internal constructor(
        internal val session: Any,
        internal val action: Action,
        // On older Android, the system credential screen is a separate
        // Activity: it intentionally stops our Activity before the result.
        internal val credentialActivity: Boolean,
    )

    data class Snapshot(
        val enabled: Boolean,
        val resumed: Boolean,
        val unlockedSession: Any?,
        val authenticating: Boolean,
    ) {
        fun allows(session: Any): Boolean = !enabled || (resumed && unlockedSession === session)
    }

    private var enabled = initiallyEnabled
    private var resumed = false
    private var unlockedSession: Any? = null
    private var active: Attempt? = null
    private var deferred: Attempt? = null

    fun snapshot() = Snapshot(enabled, resumed, unlockedSession, active != null || deferred != null)

    fun resume(session: Any?, save: (Boolean) -> Boolean): Result {
        resumed = true
        if (unlockedSession !== session) unlockedSession = null
        val attempt = deferred ?: return Result.IGNORE
        deferred = null
        return apply(attempt, session, save)
    }

    fun pause() {
        resumed = false
    }

    /** Revoke visibility whenever the Activity leaves the visible stack. */
    fun stop() {
        resumed = false
        unlockedSession = null
        // Only a launched system credential Activity may legitimately return
        // its result across our stop. Success already received and deferred
        // cannot survive another stop.
        if (active?.credentialActivity != true) active = null
        deferred = null
    }

    fun destroy() {
        resumed = false
        unlockedSession = null
        active = null
        deferred = null
    }

    fun begin(session: Any, action: Action, credentialActivity: Boolean): Attempt? {
        if (!resumed || active != null || deferred != null) return null
        val allowed = when (action) {
            Action.ENABLE -> !enabled
            Action.UNLOCK -> enabled && unlockedSession !== session
            Action.DISABLE -> enabled && unlockedSession === session
        }
        if (!allowed) return null
        return Attempt(session, action, credentialActivity).also { active = it }
    }

    fun finish(attempt: Attempt, session: Any?, success: Boolean, save: (Boolean) -> Boolean): Result {
        if (active !== attempt) return Result.IGNORE
        active = null
        if (session !== attempt.session) return Result.IGNORE
        if (!success) return Result.FAILED
        if (!resumed) {
            // Activity-result delivery can precede onResume. Never reveal
            // content until the Activity resumes with the same session.
            deferred = attempt
            return Result.DEFERRED
        }
        return apply(attempt, session, save)
    }

    /** Reconcile another Activity's installation-wide preference change. */
    fun reconcilePreference(value: Boolean) {
        if (enabled == value) return
        enabled = value
        unlockedSession = null
        active = null
        deferred = null
    }

    fun invalidateUnlock() {
        unlockedSession = null
    }

    private fun apply(attempt: Attempt, session: Any?, save: (Boolean) -> Boolean): Result {
        if (!resumed || session !== attempt.session) return Result.IGNORE
        return when (attempt.action) {
            Action.UNLOCK -> {
                if (!enabled) return Result.IGNORE
                unlockedSession = session
                Result.OK
            }
            Action.ENABLE, Action.DISABLE -> {
                val newEnabled = attempt.action == Action.ENABLE
                if (!save(newEnabled)) {
                    // A failed disk write must not reveal content in this
                    // process. The UI reports that persistence failed.
                    enabled = true
                    unlockedSession = null
                    Result.STORAGE_FAILURE
                } else {
                    enabled = newEnabled
                    unlockedSession = if (newEnabled) session else null
                    Result.OK
                }
            }
        }
    }
}
