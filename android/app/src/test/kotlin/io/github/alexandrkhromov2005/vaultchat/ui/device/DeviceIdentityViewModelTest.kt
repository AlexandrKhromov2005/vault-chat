package io.github.alexandrkhromov2005.vaultchat.ui.device

import android.os.Looper
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityMetadata
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityOperations
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityRemoteException
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityRevocationPendingException
import io.github.alexandrkhromov2005.vaultchat.core.device.DeviceIdentityState
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import org.robolectric.Shadows.shadowOf

@RunWith(SharedNativeRobolectricTestRunner::class)
class DeviceIdentityViewModelTest {
    private val server = "https://vault.example"
    private val userId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val deviceId = "44444444-4444-4444-8444-444444444444"
    private val fingerprint = "0123456789abcdef".repeat(4)
    private val enrolledAt = "2026-12-18T12:00:00Z"
    private val session = SessionState.SignedIn(ServerAddress.parse(server, allowLocalCleartext = false), userId, "alice")

    private fun metadata(
        state: DeviceIdentityState,
        fingerprint: String = this.fingerprint,
    ) = DeviceIdentityMetadata(
        server = server,
        userId = userId,
        deviceId = deviceId,
        publicKeyBytes = ByteArray(32) { 0x11 },
        fingerprint = fingerprint,
        state = state,
        enrolledAt = if (state == DeviceIdentityState.LOCAL) null else enrolledAt,
    )

    private fun settle(model: DeviceIdentityViewModel) {
        val deadline = System.currentTimeMillis() + 5_000
        while (System.currentTimeMillis() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            val state = model.state.value
            if (state is DeviceIdentityUiState.Ready && state.busy == null) return
            if (state is DeviceIdentityUiState.Ready && state.error != null && state.busy == null) return
            Thread.sleep(10)
        }
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun DeviceIdentityViewModel.ready(): DeviceIdentityUiState.Ready {
        val state = this.state.value
        assertTrue("expected Ready, got $state", state is DeviceIdentityUiState.Ready)
        return state as DeviceIdentityUiState.Ready
    }

    @Test
    fun setupSuccessRegistersTheIdentityAndShowsIt() {
        val fake = FakeDeviceIdentityOperations()
        val local = metadata(DeviceIdentityState.LOCAL)
        val registered = metadata(DeviceIdentityState.REGISTERED)
        fake.local = local
        fake.setupResult = registered
        val model = DeviceIdentityViewModel(session, fake)
        settle(model)
        assertEquals(local, model.ready().identity)

        model.setup()
        settle(model)

        val state = model.ready()
        assertEquals(registered, state.identity)
        assertNull(state.error)
        assertNull(state.busy)
        assertEquals(DeviceIdentityNotice.REGISTERED, state.notice)
        assertEquals(registered.fingerprint, state.identity?.fingerprint)
        assertEquals("setup", fake.calls.last())
    }

    @Test
    fun setupErrorKeepsTheLocalIdentityAndFingerprintVisible() {
        val fake = FakeDeviceIdentityOperations()
        val local = metadata(DeviceIdentityState.LOCAL)
        fake.local = local
        fake.setupError = DeviceIdentityRemoteException(DeviceIdentityRemoteException.NETWORK)
        val model = DeviceIdentityViewModel(session, fake)
        settle(model)

        model.setup()
        settle(model)

        val state = model.ready()
        assertEquals(local, state.identity)
        assertEquals(local.fingerprint, state.identity?.fingerprint)
        assertEquals(DeviceIdentityError.NETWORK, state.error)
        assertNull(state.busy)
        assertNull(state.notice)
        assertEquals("setup", fake.calls.last { it == "setup" })
    }

    @Test
    fun refreshErrorPreservesTheRegisteredLocalMetadata() {
        val fake = FakeDeviceIdentityOperations()
        val registered = metadata(DeviceIdentityState.REGISTERED)
        fake.local = registered
        val model = DeviceIdentityViewModel(session, fake)
        settle(model)
        assertEquals(registered, model.ready().identity)

        fake.reconcileError = DeviceIdentityRemoteException(DeviceIdentityRemoteException.NETWORK)
        model.refresh()
        settle(model)

        val state = model.ready()
        assertEquals(registered, state.identity)
        assertEquals(registered.fingerprint, state.identity?.fingerprint)
        assertEquals(DeviceIdentityError.NETWORK, state.error)
        assertEquals(listOf("reconcile", "status"), fake.calls.takeLast(2))
    }

    @Test
    fun refreshRecoversRegisteredMetadataThroughReconcile() {
        val fake = FakeDeviceIdentityOperations()
        val local = metadata(DeviceIdentityState.LOCAL)
        val registered = metadata(DeviceIdentityState.REGISTERED, fingerprint = "fedcba9876543210".repeat(4))
        fake.local = local
        val model = DeviceIdentityViewModel(session, fake)
        settle(model)

        fake.reconcileResult = registered
        model.reconcile()
        settle(model)

        val state = model.ready()
        assertEquals(registered, state.identity)
        assertNull(state.error)
    }

    @Test
    fun forgetPendingKeepsTombstoneFingerprintAndRetriesExplicitly() {
        val fake = FakeDeviceIdentityOperations()
        val registered = metadata(DeviceIdentityState.REGISTERED)
        val tombstone = metadata(DeviceIdentityState.REVOCATION_PENDING)
        fake.local = registered
        val model = DeviceIdentityViewModel(session, fake)
        settle(model)

        fake.forgetError = DeviceIdentityRevocationPendingException()
        fake.forgetUpdatesLocal = tombstone
        model.forget()
        settle(model)

        val pending = model.ready()
        assertEquals(tombstone, pending.identity)
        assertEquals(DeviceIdentityState.REVOCATION_PENDING, pending.identity?.state)
        assertEquals(tombstone.fingerprint, pending.identity?.fingerprint)
        assertTrue(pending.pending)
        assertTrue(pending.revocationPending)
        assertEquals(DeviceIdentityError.REVOCATION_PENDING, pending.error)
        assertNull(pending.busy)

        fake.forgetError = null
        fake.forgetUpdatesLocal = null
        model.forget()
        settle(model)

        val forgotten = model.ready()
        assertNull(forgotten.identity)
        assertFalse(forgotten.pending)
        assertNull(forgotten.error)
        assertEquals(DeviceIdentityNotice.FORGOTTEN, forgotten.notice)
        assertEquals(2, fake.calls.count { it == "forget" })
    }

    @Test
    fun forgetSuccessRemovesTheIdentityAndReportsIt() {
        val fake = FakeDeviceIdentityOperations()
        val registered = metadata(DeviceIdentityState.REGISTERED)
        fake.local = registered
        val model = DeviceIdentityViewModel(session, fake)
        settle(model)

        model.forget()
        settle(model)

        val state = model.ready()
        assertNull(state.identity)
        assertFalse(state.pending)
        assertNull(state.error)
        assertEquals(DeviceIdentityNotice.FORGOTTEN, state.notice)
        assertEquals("forget", fake.calls.last())
    }

    @Test
    fun conflictingSetupActionsAreNotLaunched() {
        val fake = FakeDeviceIdentityOperations()
        fake.local = metadata(DeviceIdentityState.REGISTERED)
        fake.reconcileError = DeviceIdentityRemoteException(DeviceIdentityRemoteException.KEY_CONFLICT)
        val model = DeviceIdentityViewModel(session, fake)
        settle(model)
        assertEquals(DeviceIdentityError.KEY_CONFLICT, model.ready().error)
        assertFalse("setup should be blocked for a key conflict", model.canSetup())
        val before = fake.calls.count { it == "setup" }

        model.setup()
        settle(model)

        assertEquals(before, fake.calls.count { it == "setup" })
        assertEquals(DeviceIdentityError.KEY_CONFLICT, model.ready().error)
    }

    private class FakeDeviceIdentityOperations : DeviceIdentityOperations {
        var local: DeviceIdentityMetadata? = null
        var setupResult: DeviceIdentityMetadata? = null
        var setupError: Throwable? = null
        var retryResult: DeviceIdentityMetadata? = null
        var retryError: Throwable? = null
        var reconcileResult: DeviceIdentityMetadata? = null
        var reconcileError: Throwable? = null
        var statusError: Throwable? = null
        var forgetError: Throwable? = null
        var forgetUpdatesLocal: DeviceIdentityMetadata? = null

        val calls = mutableListOf<String>()

        override suspend fun status(session: SessionState.SignedIn): DeviceIdentityMetadata? {
            calls += "status"
            statusError?.let { throw it }
            return local
        }

        override suspend fun setup(session: SessionState.SignedIn): DeviceIdentityMetadata {
            calls += "setup"
            setupError?.let { throw it }
            val result = setupResult ?: error("no setup result")
            local = result
            return result
        }

        override suspend fun retry(session: SessionState.SignedIn): DeviceIdentityMetadata {
            calls += "retry"
            retryError?.let { throw it }
            val result = retryResult ?: error("no retry result")
            local = result
            return result
        }

        override suspend fun reconcile(session: SessionState.SignedIn): DeviceIdentityMetadata? {
            calls += "reconcile"
            reconcileError?.let { throw it }
            return reconcileResult ?: local
        }

        override suspend fun forget(session: SessionState.SignedIn) {
            calls += "forget"
            forgetUpdatesLocal?.let { local = it }
            forgetError?.let { throw it }
            local = null
        }
    }
}
