package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState

/**
 * Explicit device-identity operations bound to one captured signed-in session.
 * Implemented by [DeviceIdentityManager] for production and by small fakes for
 * UI tests. There is no background retry: every operation is one explicit call
 * that either succeeds or fails for the caller to present.
 */
interface DeviceIdentityOperations {
    /** Local public metadata, or null when this account has no stored identity. */
    suspend fun status(session: SessionState.SignedIn): DeviceIdentityMetadata?

    /** Creates a local key if needed, reconciles, or enrolls with a fresh challenge. */
    suspend fun setup(session: SessionState.SignedIn): DeviceIdentityMetadata

    /** Explicit retry of [setup] with the same local key and device ID. */
    suspend fun retry(session: SessionState.SignedIn): DeviceIdentityMetadata

    /** Reconciles stored public metadata with the server through GET. */
    suspend fun reconcile(session: SessionState.SignedIn): DeviceIdentityMetadata?

    /** Forgets the local identity and revokes it on the server. */
    suspend fun forget(session: SessionState.SignedIn)
}
