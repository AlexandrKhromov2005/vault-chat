package io.github.alexandrkhromov2005.vaultchat.core.lock

import io.github.alexandrkhromov2005.vaultchat.core.lock.AppLockGate.Action
import io.github.alexandrkhromov2005.vaultchat.core.lock.AppLockGate.Result
import org.junit.Assert.*
import org.junit.Test

class AppLockGateTest {
    private val session = Any()
    private val other = Any()
    private val save: (Boolean) -> Boolean = { true }

    @Test fun optedOutIsUnchangedAndOptedInStartsLocked() {
        assertTrue(AppLockGate(false).snapshot().allows(session))
        assertFalse(AppLockGate(true).snapshot().allows(session))
    }

    @Test fun unlockIsBoundToCurrentSessionAndActivity() {
        val gate = AppLockGate(true)
        gate.resume(session, save)
        val attempt = gate.begin(session, Action.UNLOCK, false)!!
        assertEquals(Result.OK, gate.finish(attempt, session, true, save))
        assertTrue(gate.snapshot().allows(session))
        assertFalse(gate.snapshot().allows(other))
        assertFalse(AppLockGate(true).snapshot().allows(session))
        gate.pause()
        assertFalse(gate.snapshot().allows(session))
        gate.resume(other, save)
        assertFalse(gate.snapshot().allows(session))
        assertFalse(gate.snapshot().allows(other))
    }

    @Test fun stopRevokesUnlockAndRejectsLateNativeCallback() {
        val gate = AppLockGate(true)
        gate.resume(session, save)
        val attempt = gate.begin(session, Action.UNLOCK, false)!!
        gate.stop()
        gate.resume(session, save)
        assertEquals(Result.IGNORE, gate.finish(attempt, session, true, save))
        assertFalse(gate.snapshot().allows(session))
        val fresh = gate.begin(session, Action.UNLOCK, false)!!
        assertEquals(Result.OK, gate.finish(fresh, session, true, save))
        gate.stop()
        gate.resume(session, save)
        assertFalse(gate.snapshot().allows(session))
    }

    @Test fun legacyCredentialResultRequiresResumeAndExactSession() {
        val gate = AppLockGate(true)
        gate.resume(session, save)
        val attempt = gate.begin(session, Action.UNLOCK, true)!!
        gate.pause()
        gate.stop()
        assertEquals(Result.DEFERRED, gate.finish(attempt, session, true, save))
        assertFalse(gate.snapshot().allows(session))
        assertEquals(Result.OK, gate.resume(session, save))
        assertTrue(gate.snapshot().allows(session))
        gate.stop()
        gate.resume(session, save)
        val stale = gate.begin(session, Action.UNLOCK, true)!!
        gate.stop()
        assertEquals(Result.DEFERRED, gate.finish(stale, session, true, save))
        assertEquals(Result.IGNORE, gate.resume(other, save))
        assertFalse(gate.snapshot().allows(other))
    }

    @Test fun cancelledOrWrongSessionNeverUnlocks() {
        val gate = AppLockGate(true)
        gate.resume(session, save)
        val first = gate.begin(session, Action.UNLOCK, false)!!
        assertNull(gate.begin(session, Action.UNLOCK, false))
        assertEquals(Result.FAILED, gate.finish(first, session, false, save))
        val second = gate.begin(session, Action.UNLOCK, false)!!
        assertEquals(Result.IGNORE, gate.finish(first, session, true, save))
        assertEquals(Result.IGNORE, gate.finish(second, other, true, save))
        assertFalse(gate.snapshot().allows(session))
    }

    @Test fun settingChangesRequireFreshAuthenticationAndFailClosedOnWriteFailure() {
        val gate = AppLockGate(false)
        val written = mutableListOf<Boolean>()
        val record: (Boolean) -> Boolean = { written.add(it); true }
        gate.resume(session, record)
        val enable = gate.begin(session, Action.ENABLE, false)!!
        assertTrue(written.isEmpty())
        assertEquals(Result.OK, gate.finish(enable, session, true, record))
        assertEquals(listOf(true), written)
        assertTrue(gate.snapshot().enabled)
        val disable = gate.begin(session, Action.DISABLE, false)!!
        assertEquals(Result.STORAGE_FAILURE, gate.finish(disable, session, true) { false })
        assertTrue(gate.snapshot().enabled)
        assertFalse(gate.snapshot().allows(session))
        assertNull(gate.begin(session, Action.DISABLE, false))
    }

    @Test fun successfulDisableOnlyAfterFreshAuthentication() {
        val gate = AppLockGate(true)
        gate.resume(session, save)
        assertNull(gate.begin(session, Action.DISABLE, false))
        val unlock = gate.begin(session, Action.UNLOCK, false)!!
        gate.finish(unlock, session, true, save)
        val disable = gate.begin(session, Action.DISABLE, false)!!
        assertTrue(gate.snapshot().enabled)
        assertEquals(Result.OK, gate.finish(disable, session, true) { !it })
        assertFalse(gate.snapshot().enabled)
        assertTrue(gate.snapshot().allows(other))
    }

    @Test fun anotherActivityEnablingPreferenceRevokesOptOutAndOldAttempt() {
        val gate = AppLockGate(false)
        gate.resume(session, save)
        val attempt = gate.begin(session, Action.ENABLE, false)!!
        gate.reconcilePreference(true)
        assertFalse(gate.snapshot().allows(session))
        assertEquals(Result.IGNORE, gate.finish(attempt, session, true, save))
        assertFalse(gate.snapshot().allows(session))
    }

    @Test fun deferredResultCannotSurviveAnotherStopOrDeviceCredentialRemoval() {
        val gate = AppLockGate(true)
        gate.resume(session, save)
        val native = gate.begin(session, Action.UNLOCK, false)!!
        gate.pause()
        assertEquals(Result.DEFERRED, gate.finish(native, session, true, save))
        gate.stop()
        assertEquals(Result.IGNORE, gate.resume(session, save))
        assertFalse(gate.snapshot().allows(session))

        val legacy = gate.begin(session, Action.UNLOCK, true)!!
        gate.pause()
        gate.stop()
        assertEquals(Result.DEFERRED, gate.finish(legacy, session, true, save))
        assertEquals(Result.IGNORE, gate.resume(null, save))
        assertFalse(gate.snapshot().allows(session))
    }

    @Test fun destroyedGateRejectsLegacyCredentials() {
        val gate = AppLockGate(true)
        gate.resume(session, save)
        val attempt = gate.begin(session, Action.UNLOCK, true)!!
        gate.stop()
        gate.destroy()
        assertEquals(Result.IGNORE, gate.finish(attempt, session, true, save))
        assertFalse(gate.snapshot().allows(session))
    }
}
