package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState

/** Behavioral stubs for the Red commit; Green supplies the orchestration. */
class DeviceIdentityManager(
    private val store: EncryptedFileDeviceIdentityStore,
    private val api: DeviceIdentityApi,
) {
    suspend fun status(): DeviceIdentityMetadata? = throw UnsupportedOperationException("Red: local identity status")

    suspend fun status(session: SessionState.SignedIn): DeviceIdentityMetadata? =
        throw UnsupportedOperationException("Red: session identity status")

    suspend fun setup(session: SessionState.SignedIn): DeviceIdentityMetadata =
        throw UnsupportedOperationException("Red: device enrollment")

    suspend fun retry(session: SessionState.SignedIn): DeviceIdentityMetadata =
        throw UnsupportedOperationException("Red: enrollment retry")

    suspend fun reconcile(session: SessionState.SignedIn): DeviceIdentityMetadata? =
        throw UnsupportedOperationException("Red: device reconciliation")

    suspend fun forget(session: SessionState.SignedIn): Unit =
        throw UnsupportedOperationException("Red: device revocation")
}
