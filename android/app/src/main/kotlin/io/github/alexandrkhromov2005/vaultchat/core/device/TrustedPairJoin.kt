package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import android.database.DatabaseErrorHandler
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteDatabaseCorruptException
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import uniffi.vault_e2ee.PairSession
import uniffi.vault_e2ee.PairSessionException
import uniffi.vault_e2ee.authenticateRoomBoundPairJournalJoin
import uniffi.vault_e2ee.joinPairSession
import uniffi.vault_e2ee.joinRoomBoundPairSession
import uniffi.vault_e2ee.prepareRoomBoundPairJournalJoin

private const val MAX_PAIR_WELCOME_BYTES = 64 * 1024
private const val MAX_PAIR_RATCHET_TREE_BYTES = 128 * 1024
private const val MAX_PAIR_AAD_BYTES = 1024
private const val MAX_PAIR_CIPHERTEXT_BYTES = 64 * 1024
private const val MAX_PAIR_ENVELOPE_BYTES = 64 * 1024
private const val MAX_PAIR_PLAINTEXT_BYTES = 16 * 1024

internal class TrustedPairJoinException : Exception("trusted pair operation rejected")

internal data class TrustedPairRoomBoundContext(
    val roomId: String,
    val groupId: String,
    val epoch: ULong,
    val selfDeviceId: String,
)

internal fun requireRoomBoundContext(
    session: PairSession,
    selfStateJson: String,
    peerStateJson: String,
    expectedRoomId: String,
    expectedGroupId: String,
    expectedSelfDeviceId: String,
    reject: () -> Nothing,
) {
    val context = try {
        session.roomBoundContext(selfStateJson, peerStateJson)
    } catch (_: PairSessionException) {
        reject()
    }
    if (context.roomId != expectedRoomId ||
        context.groupId != expectedGroupId ||
        context.selfDeviceId != expectedSelfDeviceId
    ) {
        reject()
    }
}

/**
 * One locally issued, journal-backed MLS receiver join. The native session is
 * in-memory only: this step does not persist group state or make the ratchet
 * restart-safe. The journal consumes the exact sealed KeyPackage before the
 * native join, so a failed join leaves an immutable tombstone.
 */
internal class TrustedPairJoinManager(
    private val server: String,
    private val accountId: String,
    private val peerUserId: String,
    private val capturedSession: SessionState.SignedIn,
    private val identityStore: EncryptedFileDeviceIdentityStore,
    private val ownTrust: DeviceTrustManager,
    private val peerTrust: DeviceTrustManager,
    private val journalForDevice: (String) -> KeyPackageJournal,
    private val wrappingKeyStoreForDevice: (String, File) -> KeyPackageWrappingKeyStore,
    private val checkSession: () -> Unit,
) {
    init {
        DeviceIdentityCrypto.requireCanonicalServer(server)
        DeviceIdentityCrypto.requireCanonicalUuid(accountId, "account ID")
        DeviceIdentityCrypto.requireCanonicalUuid(peerUserId, "peer user ID")
        if (peerUserId == accountId) {
            throw DeviceIdentityMismatchException("pair peer must be a distinct account")
        }
        if (capturedSession.server.toString() != server || capturedSession.userId != accountId) {
            throw DeviceIdentityUnauthenticatedException()
        }
    }

    suspend fun join(
        peerDeviceId: String,
        groupId: String,
        ref: String,
        welcome: ByteArray,
        ratchetTree: ByteArray,
    ): TrustedPairReceiver = joinInternal(
        roomBound = false,
        roomId = null,
        peerDeviceId = peerDeviceId,
        groupId = groupId,
        ref = ref,
        welcome = welcome,
        ratchetTree = ratchetTree,
    )

    suspend fun joinRoomBound(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        ref: String,
        welcome: ByteArray,
        ratchetTree: ByteArray,
    ): TrustedPairReceiver = joinInternal(
        roomBound = true,
        roomId = roomId,
        peerDeviceId = peerDeviceId,
        groupId = groupId,
        ref = ref,
        welcome = welcome,
        ratchetTree = ratchetTree,
    )

    /**
     * Real delivery-bound generation-1 install. Current accepted owner key
     * authenticates all three bounded artifacts before irreversible claim.
     * A committed claim is never rolled back, reprocessed, or reused after
     * an uncertain failure. No live MLS handle or server ACK is released.
     */
    internal suspend fun installDeliveryJoin(
        input: PairDeliveryReadManifest,
        pairStore: PairStateWrappingKeyStore,
    ): PendingDeliveryJoin {
        checkSession()
        val identity = identityStore.load() ?: throw DeviceIdentityMissingException()
        checkOwnIdentity(identity)
        val scope = input.scope
        if (scope.ownerUserId != peerUserId || scope.recipientUserId != accountId ||
            scope.recipientDeviceId != identity.deviceId
        ) throw TrustedPairJoinException()
        pairStore.requireScope(server, accountId, identity.deviceId, peerUserId, scope.ownerDeviceId, scope.roomId, scope.groupId)
        val own = ownTrust.status(capturedSession)
        val peer = peerTrust.status(capturedSession)
        val ownAccepted = validateAcceptedSnapshot(own, accountId)
        val peerAccepted = validateAcceptedSnapshot(peer, peerUserId)
        if (scope.recipientTrust != ownAccepted.version.toLong() || scope.ownerTrust != peerAccepted.version.toLong() ||
            !PairDeliveryManifest.activeDeviceKey(ownAccepted, accountId, identity.deviceId).contentEquals(identity.publicKey)
        ) throw TrustedPairJoinException()
        val verified = PairDeliveryManifest.Verified.verify(
            input, PairDeliveryManifest.activeDeviceKey(peerAccepted, peerUserId, scope.ownerDeviceId),
        )
        try {
            requireExactState(identity, own, peer)
            // Refuse existing/ambiguous state before burning a fresh claim.
            PairStateDeliveryJournal.requireAbsent(pairStore.journalDatabaseFile)
            val journal = journalForDevice(identity.deviceId)
            val claim = KeyPackageJournal.PairClaim(
                KeyPackageJournalStorage.scopeId(server, accountId, identity.deviceId),
                scope.reference, scope.keyPackageWireDigest, scope.recipientTrust, pairStore.journalScopeDigest,
            )
            if (journal.scopeId != claim.scopeId) throw TrustedPairJoinException()
            val wrappingKeys = wrappingKeyStoreForDevice(identity.deviceId, journal.databaseFile)
            // A real issued KeyPackage has an existing wrapping key; none can
            // be manufactured for a pending/missing/corrupt record.
            wrappingKeys.withKey(allowCreate = false) { keyPackageKey ->
                requireExactState(identity, own, peer)
                journal.withFreshPairClaim(claim) { _, sealedPackage ->
                    requireExactState(identity, own, peer)
                    PairStateOwnerLock(pairStore).withJournalKeys { stateKey, _, _ ->
                        checkSession()
                        PairStateDeliveryJournal.requireAbsent(pairStore.journalDatabaseFile)
                        val nativeScope = PairStateDeliveryJournal.nativeScope(claim, verified.binding)
                        val candidate = try {
                            prepareRoomBoundPairJournalJoin(
                                ownAccepted.stateJson, accountId, identity.deviceId,
                                peerAccepted.stateJson, peerUserId, scope.ownerDeviceId, scope.groupId, scope.roomId,
                                sealedPackage, keyPackageKey, deviceIdentityStorageId(server, accountId).hexToByteArray(),
                                scope.reference, verified.welcome, verified.tree, stateKey, nativeScope.hexToByteArray(),
                            )
                        } catch (_: PairSessionException) {
                            throw TrustedPairJoinException()
                        }
                        val sealed = candidate.sealed
                        try {
                            PairStateDeliveryJournal.installFresh(
                                pairStore.journalDatabaseFile, claim, verified.binding, candidate.consumedReference,
                                candidate.generation, candidate.epoch, sealed, checkSession,
                            )
                        } finally {
                            sealed.fill(0)
                        }
                    }
                }
            }
            // Only a new read of committed state under existing-only owner
            // keys can authenticate the local ACK identity. Trust must still
            // be exact after commit; otherwise release nothing.
            requireExactState(identity, own, peer)
            val recovered = recoverDeliveryJoin(scope.roomId, scope.ownerDeviceId, scope.groupId, pairStore)
            if (recovered.binding != verified.binding || recovered.consumedReference != claim.ref ||
                recovered.keyPackageWireDigest != claim.wireDigest || recovered.recipientTrust != claim.trustVersion
            ) throw TrustedPairJoinException()
            requireExactState(identity, own, peer)
            return recovered
        } finally {
            verified.wipe()
        }
    }

    /**
     * Existing-only restart path. The protected pair identity, device-wide
     * consumed claim and current trust are independent of SQLite metadata.
     * Native AAD authenticates exact persisted binding + manifest + owner
     * trust before any local pending identity escapes. No signing/transport.
     */
    internal suspend fun recoverDeliveryJoin(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        pairStore: PairStateWrappingKeyStore,
    ): PendingDeliveryJoin = recoverDeliveryJoinScoped(roomId, peerDeviceId, groupId, pairStore, null) { System.currentTimeMillis() * 1_000L }

    /** Separate concrete current-provision resolver. Even with a valid local
     * historical row this returns only the native pending tuple, not admission. */
    internal suspend fun recoverHistoricalPending(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        pairStore: PairStateWrappingKeyStore,
        remote: SessionPairDeliveryAckRemote,
        nowMicros: () -> Long = { System.currentTimeMillis() * 1_000L },
    ): PendingDeliveryJoin = recoverDeliveryJoinScoped(roomId, peerDeviceId, groupId, pairStore, remote, nowMicros)

    private suspend fun recoverDeliveryJoinScoped(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        pairStore: PairStateWrappingKeyStore,
        historicalRemote: SessionPairDeliveryAckRemote?,
        nowMicros: () -> Long,
    ): PendingDeliveryJoin {
        checkSession()
        if (historicalRemote != null) {
            if (historicalRemote.serverOrigin != server) throw TrustedPairJoinException()
            historicalRemote.requireCapturedSession(capturedSession)
        }
        val identity = identityStore.load() ?: throw DeviceIdentityMissingException()
        checkOwnIdentity(identity)
        pairStore.requireScope(server, accountId, identity.deviceId, peerUserId, peerDeviceId, roomId, groupId)
        val own = ownTrust.status(capturedSession)
        val peer = peerTrust.status(capturedSession)
        val ownAccepted = validateAcceptedSnapshot(own, accountId)
        val peerAccepted = validateAcceptedSnapshot(peer, peerUserId)
        if (!PairDeliveryManifest.activeDeviceKey(ownAccepted, accountId, identity.deviceId).contentEquals(identity.publicKey)) {
            throw TrustedPairJoinException()
        }
        PairDeliveryManifest.activeDeviceKey(peerAccepted, peerUserId, peerDeviceId)
        val journal = journalForDevice(identity.deviceId)
        val claim = journal.readPairClaim(
            KeyPackageJournalStorage.scopeId(server, accountId, identity.deviceId), pairStore.journalScopeDigest,
        )
        if (claim.trustVersion != ownAccepted.version.toLong()) throw TrustedPairJoinException()
        requireExactState(identity, own, peer)
        val result = PairStateOwnerLock(pairStore).withExistingJournalKeys { stateKey, _, _ ->
            checkSession()
            if (historicalRemote == null) {
                // Generic/mockable legacy ACK recovery never silently accepts v4.
                PairStateDeliveryJournal.readExisting(pairStore.journalDatabaseFile, claim) { pending ->
                    authenticatePendingDelivery(identity, ownAccepted, peerAccepted, roomId, peerDeviceId, groupId, claim, pending, stateKey)
                }
            } else {
                PairStateDeliveryJournal.readHistoricalPending(pairStore.journalDatabaseFile, claim, historicalRemote.expectedDeploymentId,
                    historicalRemote.expectedFamilyId, checkSession) { pending, history ->
                    val result = authenticatePendingDelivery(identity, ownAccepted, peerAccepted, roomId, peerDeviceId, groupId, claim, pending, stateKey)
                    if (history != null) {
                        val context = observationContext(identity, ownAccepted, peerAccepted, roomId, peerDeviceId, groupId,
                            claim, pending, historicalRemote.expectedDeploymentId, historicalRemote.expectedFamilyId)
                        val key = PairDeliveryManifest.activeDeviceKey(ownAccepted, accountId, identity.deviceId)
                        val observed = pairStore.openHistoricalObservation(context, history, key)
                        // Historical integrity is not live status. This resolver
                        // supports only exact current/unexpired concrete ACK flow.
                        val now = nowMicros()
                        if (observed.expiresAtMicros <= now || observed.acknowledgedAtMicros > now) throw TrustedPairJoinException()
                    }
                    result
                }
            }
        }
        requireExactState(identity, own, peer)
        historicalRemote?.requireCapturedSession(capturedSession)
        return result
    }

    private fun authenticatePendingDelivery(
        identity: DeviceIdentityMetadata,
        own: DeviceTrustAccepted,
        peer: DeviceTrustAccepted,
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        claim: KeyPackageJournal.PairClaim,
        pending: PairStateDeliveryJournal.Pending,
        stateKey: ByteArray,
    ): PendingDeliveryJoin {
        if (pending.binding.ownerTrust != peer.version.toLong()) throw TrustedPairJoinException()
        val nativeAck = try {
            authenticateRoomBoundPairJournalJoin(
                own.stateJson, accountId, identity.deviceId, peer.stateJson, peerUserId, peerDeviceId, groupId, roomId,
                pending.sealed, stateKey, pending.nativeScope.hexToByteArray(), PairDeliveryManifest.INITIAL_EPOCH,
            )
        } catch (_: PairSessionException) { throw TrustedPairJoinException() }
        if (nativeAck != pending.localAckId) throw TrustedPairJoinException()
        checkSession()
        return PendingDeliveryJoin(pending.binding, claim.ref, claim.wireDigest, claim.trustVersion, nativeAck)
    }

    /** Only after native authentication of this exact pending row under owner. */
    private fun observationContext(
        identity: DeviceIdentityMetadata,
        own: DeviceTrustAccepted,
        peer: DeviceTrustAccepted,
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        claim: KeyPackageJournal.PairClaim,
        pending: PairStateDeliveryJournal.Pending,
        deployment: String,
        family: String,
    ): PairHistoricalAckContext {
        val fields = PairDeliveryAckFields(roomId, groupId, peerDeviceId, identity.deviceId, pending.binding.ownerTrust,
            claim.trustVersion, pending.binding.binding, claim.ref, pending.binding.manifestDigest)
        val enrolled = identity.enrolledAt ?: throw TrustedPairJoinException()
        return PairHistoricalAckContext(server, deployment, family, peerUserId, accountId, fields, claim.pairScopeDigest,
            pending.nativeScope, pending.localAckId, DeviceIdentityCrypto.sha256Hex(pending.sealed), claim.wireDigest,
            identity.fingerprint, DeviceIdentityCrypto.sha256Hex(enrolled.encodeToByteArray()),
            DeviceIdentityCrypto.sha256Hex(own.stateJson.encodeToByteArray()), DeviceIdentityCrypto.sha256Hex(peer.stateJson.encodeToByteArray()))
    }

    /**
     * Private, unactivated delivery ACK coordinator. A native authenticated
     * v3 pending read is required before requesting a challenge, signing, and
     * actual submit. Nothing signs an input supplied by the UI or a server
     * without the immutable committed local claim/state provenance.
     *
     * The remote seam has no production implementation yet. On an ambiguous
     * network outcome we leave v3 pending unchanged and never retransmit the
     * same nonce. A deliberate future call may request a new proof for the
     * exact same stable registered-device receipt. Returned receipt is not
     * a durable acceptance transition or permission to activate MLS traffic.
     */
    internal suspend fun acknowledgeDelivery(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        pairStore: PairStateWrappingKeyStore,
        remote: PairDeliveryAckRemote,
        nowMicros: () -> Long = { System.currentTimeMillis() * 1_000L },
    ): PairDeliveryAckReceipt = acknowledgeVerified(roomId, peerDeviceId, groupId, pairStore, remote, nowMicros).receipt

    private class VerifiedAckExchange(
        val identity: DeviceIdentityMetadata,
        val own: DeviceTrustSnapshot,
        val peer: DeviceTrustSnapshot,
        val pending: PendingDeliveryJoin,
        val fields: PairDeliveryAckFields,
        val deployment: String,
        val family: String,
        val receipt: PairDeliveryAckReceipt,
    )

    private suspend fun acknowledgeVerified(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        pairStore: PairStateWrappingKeyStore,
        remote: PairDeliveryAckRemote,
        nowMicros: () -> Long,
        knownPublication: PairDeliveryPublishReceipt? = null,
        historicalRemote: SessionPairDeliveryAckRemote? = null,
    ): VerifiedAckExchange {
        checkSession()
        if (historicalRemote != null && historicalRemote !== remote) throw TrustedPairJoinException()
        val identity = identityStore.load() ?: throw DeviceIdentityMissingException()
        checkOwnIdentity(identity)
        val deployment = remote.expectedDeploymentId
        if (remote.serverOrigin != server || !DeviceIdentityCrypto.isCanonicalUuid(deployment)) {
            throw TrustedPairJoinException()
        }
        pairStore.requireScope(server, accountId, identity.deviceId, peerUserId, peerDeviceId, roomId, groupId)
        val own = ownTrust.status(capturedSession)
        val peer = peerTrust.status(capturedSession)
        val pending = recoverDeliveryJoinScoped(roomId, peerDeviceId, groupId, pairStore, historicalRemote, nowMicros)
        requireExactState(identity, own, peer)
        val fields = PairDeliveryAckFields(
            roomId, groupId, peerDeviceId, identity.deviceId, pending.binding.ownerTrust,
            pending.recipientTrust, pending.binding.binding, pending.consumedReference, pending.binding.manifestDigest,
        )
        if (knownPublication != null) {
            val now = nowMicros()
            if (knownPublication.binding != fields.binding || knownPublication.manifestDigest != fields.manifestDigest ||
                knownPublication.publishedAtMicros <= 0L || knownPublication.publishedAtMicros > now ||
                knownPublication.expiresAtMicros <= now || knownPublication.expiresAtMicros - knownPublication.publishedAtMicros > 86_400_000_000L
            ) throw TrustedPairJoinException()
        }

        suspend fun requireSamePending() {
            if (remote.serverOrigin != server || remote.expectedDeploymentId != deployment) throw TrustedPairJoinException()
            requireExactState(identity, own, peer)
            if (recoverDeliveryJoinScoped(roomId, peerDeviceId, groupId, pairStore, historicalRemote, nowMicros) != pending) throw TrustedPairJoinException()
            requireExactState(identity, own, peer)
        }

        // At-most-once challenge request under the captured authenticated
        // origin/session. Deployment must be independently pinned by adapter.
        requireSamePending()
        val challenge = remote.issueChallengeOnce(capturedSession, fields)
        requireSamePending()
        if (knownPublication != null && challenge.expiresAtMicros > knownPublication.expiresAtMicros) throw TrustedPairJoinException()
        val transcript = PairDeliveryAckTranscript.build(
            fields, peerUserId, accountId, challenge, deployment, nowMicros(),
        )
        // Exact committed native provenance checked again before the only
        // narrow signing call; no local ACK identity is disclosed to Auth.
        requireSamePending()
        transcript.requireFresh(nowMicros())
        val signatures = identityStore.signDeliveryAck(identity, transcript, checkSession)
        val submission = try {
            PairDeliveryAckSubmission(
                fields, challenge.nonce, signatures.outer.toHexString(), signatures.stable.toHexString(),
            )
        } finally {
            signatures.wipe()
        }

        val beforeSendCalled = AtomicBoolean(false)
        val beforeSendPassed = AtomicBoolean(false)
        requireSamePending()
        transcript.requireFresh(nowMicros())
        val receipt = remote.submitOnce(capturedSession, submission) {
            // Future real adapter invokes this INSIDE SessionManager.authorizedOnce
            // after its credentials are obtained. Reject callback reuse.
            if (!beforeSendCalled.compareAndSet(false, true)) throw TrustedPairJoinException()
            requireSamePending()
            transcript.requireFresh(nowMicros())
            beforeSendPassed.set(true)
        }
        if (!beforeSendPassed.get()) throw TrustedPairJoinException()
        requireSamePending()
        transcript.verifyReceipt(receipt, submission.recipientSignature, nowMicros())
        if (knownPublication != null && (receipt.expiresAtMicros != knownPublication.expiresAtMicros ||
                receipt.acknowledgedAtMicros < knownPublication.publishedAtMicros)
        ) throw TrustedPairJoinException()
        // No mutation/unlock. Generic remote calls expose only the receipt;
        // the private exact exchange never escapes to a mockable caller.
        return VerifiedAckExchange(identity, own, peer, pending, fields, deployment, challenge.familyId, receipt)
    }

    /**
     * Unactivated historical observation prerequisite. Only the final
     * independently provisioned concrete HTTPS adapter can reach this path.
     * Live verified ACK and exact existing native pending state are rechecked
     * under owner/keys before the existing-alias seal/open roundtrip. Ciphertext
     * is discarded: no schema change, receipt write, accepted phase or unlock.
     * Session/trust failures after the remote commit do not imply rollback.
     */
    internal suspend fun acknowledgeAndVerifyHistoricalSeal(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        pairStore: PairStateWrappingKeyStore,
        remote: SessionPairDeliveryAckRemote,
        knownPublication: PairDeliveryPublishReceipt,
        nowMicros: () -> Long = { System.currentTimeMillis() * 1_000L },
    ): PairDeliveryAckReceipt {
        val exchange = acknowledgeVerified(roomId, peerDeviceId, groupId, pairStore, remote, nowMicros, knownPublication)
        if (exchange.family != remote.expectedFamilyId || exchange.deployment != remote.expectedDeploymentId ||
            remote.serverOrigin != server || exchange.receipt.expiresAtMicros <= nowMicros()
        ) throw TrustedPairJoinException()
        val identity = exchange.identity
        requireExactState(identity, exchange.own, exchange.peer)
        val own = validateAcceptedSnapshot(exchange.own, accountId)
        val peer = validateAcceptedSnapshot(exchange.peer, peerUserId)
        val recipientKey = PairDeliveryManifest.activeDeviceKey(own, accountId, identity.deviceId)
        if (!recipientKey.contentEquals(identity.publicKey) || own.version.toLong() != exchange.pending.recipientTrust ||
            peer.version.toLong() != exchange.pending.binding.ownerTrust
        ) throw TrustedPairJoinException()
        PairDeliveryManifest.activeDeviceKey(peer, peerUserId, peerDeviceId)
        val enrolled = identity.enrolledAt ?: throw TrustedPairJoinException()
        val journal = journalForDevice(identity.deviceId)
        val claim = journal.readPairClaim(KeyPackageJournalStorage.scopeId(server, accountId, identity.deviceId), pairStore.journalScopeDigest)
        if (claim.ref != exchange.pending.consumedReference || claim.wireDigest != exchange.pending.keyPackageWireDigest ||
            claim.trustVersion != exchange.pending.recipientTrust
        ) throw TrustedPairJoinException()
        requireExactState(identity, exchange.own, exchange.peer)
        PairStateOwnerLock(pairStore).withExistingJournalKeys { stateKey, _, _ ->
            checkSession()
            PairStateDeliveryJournal.readExisting(pairStore.journalDatabaseFile, claim) { pending ->
                if (pending.binding != exchange.pending.binding || pending.localAckId != exchange.pending.localAckIdentity) throw TrustedPairJoinException()
                val nativeAck = try {
                    authenticateRoomBoundPairJournalJoin(
                        own.stateJson, accountId, identity.deviceId, peer.stateJson, peerUserId, peerDeviceId,
                        groupId, roomId, pending.sealed, stateKey, pending.nativeScope.hexToByteArray(), PairDeliveryManifest.INITIAL_EPOCH,
                    )
                } catch (_: PairSessionException) { throw TrustedPairJoinException() }
                if (nativeAck != pending.localAckId || exchange.receipt.expiresAtMicros <= nowMicros()) throw TrustedPairJoinException()
                checkSession()
                val context = PairHistoricalAckContext(server, exchange.deployment, exchange.family, peerUserId, accountId,
                    exchange.fields, claim.pairScopeDigest, pending.nativeScope, nativeAck, DeviceIdentityCrypto.sha256Hex(pending.sealed),
                    claim.wireDigest, identity.fingerprint, DeviceIdentityCrypto.sha256Hex(enrolled.encodeToByteArray()),
                    DeviceIdentityCrypto.sha256Hex(own.stateJson.encodeToByteArray()), DeviceIdentityCrypto.sha256Hex(peer.stateJson.encodeToByteArray()))
                pairStore.verifyHistoricalReceiptSeal(context, exchange.receipt, recipientKey)
                checkSession()
            }
        }
        requireExactState(identity, exchange.own, exchange.peer)
        if (exchange.receipt.expiresAtMicros <= nowMicros()) throw TrustedPairJoinException()
        return exchange.receipt
    }

    /**
     * Unactivated local historical observation. Only the concrete final
     * independently provisioned live HTTPS ACK can reach this private
     * verified exchange/write flow. No arbitrary commit(receipt), current
     * server status from local history, accepted phase or MLS admission.
     */
    internal suspend fun acknowledgeAndObserveHistoricalReceipt(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        pairStore: PairStateWrappingKeyStore,
        remote: SessionPairDeliveryAckRemote,
        knownPublication: PairDeliveryPublishReceipt,
        nowMicros: () -> Long = { System.currentTimeMillis() * 1_000L },
    ): PairDeliveryAckReceipt {
        val exchange = acknowledgeVerified(roomId, peerDeviceId, groupId, pairStore, remote, nowMicros, knownPublication, remote)
        if (exchange.family != remote.expectedFamilyId || exchange.deployment != remote.expectedDeploymentId ||
            remote.serverOrigin != server || exchange.receipt.expiresAtMicros <= nowMicros()
        ) throw TrustedPairJoinException()
        val identity = exchange.identity
        requireExactState(identity, exchange.own, exchange.peer)
        val own = validateAcceptedSnapshot(exchange.own, accountId)
        val peer = validateAcceptedSnapshot(exchange.peer, peerUserId)
        val recipientKey = PairDeliveryManifest.activeDeviceKey(own, accountId, identity.deviceId)
        if (!recipientKey.contentEquals(identity.publicKey) || own.version.toLong() != exchange.pending.recipientTrust ||
            peer.version.toLong() != exchange.pending.binding.ownerTrust
        ) throw TrustedPairJoinException()
        PairDeliveryManifest.activeDeviceKey(peer, peerUserId, peerDeviceId)
        val claim = journalForDevice(identity.deviceId).readPairClaim(
            KeyPackageJournalStorage.scopeId(server, accountId, identity.deviceId), pairStore.journalScopeDigest)
        if (claim.ref != exchange.pending.consumedReference || claim.wireDigest != exchange.pending.keyPackageWireDigest ||
            claim.trustVersion != exchange.pending.recipientTrust
        ) throw TrustedPairJoinException()
        requireExactState(identity, exchange.own, exchange.peer)
        PairStateOwnerLock(pairStore).withExistingJournalKeys { stateKey, _, _ ->
            checkSession()
            // Exact native row is authenticated inside the SAME owner-held
            // SQLite transaction that performs the one immutable observation.
            fun context(pending: PairStateDeliveryJournal.Pending): PairHistoricalAckContext {
                val authenticated = authenticatePendingDelivery(identity, own, peer, roomId, peerDeviceId, groupId, claim, pending, stateKey)
                if (authenticated != exchange.pending || exchange.receipt.expiresAtMicros <= nowMicros()) throw TrustedPairJoinException()
                return observationContext(identity, own, peer, roomId, peerDeviceId, groupId, claim, pending, exchange.deployment, exchange.family)
                    .also { if (it.fields != exchange.fields) throw TrustedPairJoinException() }
            }
            PairStateDeliveryJournal.storeHistoricalObservation(pairStore.journalDatabaseFile, claim, exchange.deployment, exchange.family, checkSession,
                prepare = { pending -> pairStore.sealHistoricalObservation(context(pending), exchange.receipt, recipientKey) },
                verify = { pending, sealed ->
                    if (pairStore.openHistoricalObservation(context(pending), sealed, recipientKey) != exchange.receipt) throw TrustedPairJoinException()
                    checkSession()
                },
            )
        }
        // Session/trust failures now do not prove rollback. A committed
        // historical observation may remain but never releases an app handle.
        requireExactState(identity, exchange.own, exchange.peer)
        if (recoverHistoricalPending(roomId, peerDeviceId, groupId, pairStore, remote, nowMicros) != exchange.pending ||
            exchange.receipt.expiresAtMicros <= nowMicros()) throw TrustedPairJoinException()
        requireExactState(identity, exchange.own, exchange.peer)
        return exchange.receipt
    }

    /**
     * Recovery-only local identity of an existing pending join ACK. This does
     * not send or accept an ACK, recreate MLS state, load a live handle, or
     * permit data-plane use. The eventual transport must independently
     * linearize fresh trust at actual submission and verify server acceptance.
     */
    internal suspend fun recoverRoomBoundJoinAckIdentity(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        pairStore: PairStateWrappingKeyStore,
    ): String {
        checkSession()
        val identity = identityStore.load() ?: throw DeviceIdentityMissingException()
        checkOwnIdentity(identity)
        pairStore.requireScope(server, accountId, identity.deviceId, peerUserId, peerDeviceId, roomId, groupId)
        val own = ownTrust.status(capturedSession)
        val peer = peerTrust.status(capturedSession)
        val ownAccepted = validateAcceptedSnapshot(own, accountId)
        val peerAccepted = validateAcceptedSnapshot(peer, peerUserId)
        val journal = journalForDevice(identity.deviceId)
        // Device journal owns claim lookup by protected raw pair scope; do not
        // derive device claim fields from the pair DB. Its lock is released
        // before taking the pair owner lock.
        val claim = journal.readPairClaim(
            KeyPackageJournalStorage.scopeId(server, accountId, identity.deviceId), pairStore.journalScopeDigest,
        )
        if (claim.trustVersion != ownAccepted.version.toLong()) throw TrustedPairJoinException()
        requireExactState(identity, own, peer)
        val ack = PairStateOwnerLock(pairStore).withExistingJournalKeys { stateKey, _, _ ->
            checkSession()
            val result = readAuthenticatedJoinAck(
                pairStore, claim, identity.deviceId, peerDeviceId, roomId, groupId,
                ownAccepted.stateJson, peerAccepted.stateJson, stateKey,
            )
            checkSession()
            result
        }
        requireExactState(identity, own, peer)
        return ack
    }

    @Suppress("LongParameterList")
    private fun readAuthenticatedJoinAck(
        store: PairStateWrappingKeyStore,
        claim: KeyPackageJournal.PairClaim,
        selfDeviceId: String,
        peerDeviceId: String,
        roomId: String,
        groupId: String,
        selfStateJson: String,
        peerStateJson: String,
        stateKey: ByteArray,
    ): String {
        val file = store.journalDatabaseFile
        requireExistingJournalFile(file)
        val database = SQLiteDatabase.openDatabase(
            file.path, null, SQLiteDatabase.OPEN_READWRITE,
            object : DatabaseErrorHandler {
                override fun onCorruption(dbObj: SQLiteDatabase) { throw SQLiteDatabaseCorruptException() }
            },
        )
        try {
            // OPEN_READWRITE without CREATE permits SQLite's existing hot
            // rollback-journal recovery; no sidecar deletion or repair/reset.
            requireExistingJournalFile(file)
            database.rawQuery("PRAGMA journal_mode", null).use { cursor ->
                if (!cursor.moveToFirst() || cursor.getString(0)?.lowercase() !in setOf("delete", "truncate", "persist") ||
                    cursor.moveToNext()
                ) throw TrustedPairJoinException()
            }
            // Rollback journal mode is connection-local: Android may reopen
            // a DELETE-mode file using its TRUNCATE/PERSIST default. Reject WAL
            // and unsafe modes above, then require DELETE on this connection.
            database.rawQuery("PRAGMA journal_mode = DELETE", null).use { cursor ->
                if (!cursor.moveToFirst() || !cursor.getString(0).equals("delete", ignoreCase = true) || cursor.moveToNext()) {
                    throw TrustedPairJoinException()
                }
            }
            requireExistingJournalFile(file)
            database.execSQL("PRAGMA synchronous = FULL")
            database.rawQuery("PRAGMA synchronous", null).use { cursor ->
                if (!cursor.moveToFirst() || cursor.getInt(0) != 2 || cursor.moveToNext()) throw TrustedPairJoinException()
            }
            database.setForeignKeyConstraintsEnabled(true)
            database.execSQL("PRAGMA recursive_triggers = ON")
            database.beginTransaction()
            try {
                val pending = PairStateJournalRows.readJoinedPending(database, store.journalScopeDigest, claim)
                val sealed = pending.state.copySealed()
                val ack = try {
                    authenticateRoomBoundPairJournalJoin(
                        selfStateJson, accountId, selfDeviceId,
                        peerStateJson, peerUserId, peerDeviceId, groupId, roomId,
                        sealed, stateKey, pending.nativeScopeDigest.hexToByteArray(), pending.epoch,
                    )
                } catch (_: PairSessionException) {
                    throw TrustedPairJoinException()
                } finally {
                    sealed.fill(0)
                }
                if (ack != pending.acknowledgementId) throw TrustedPairJoinException()
                checkSession()
                database.setTransactionSuccessful()
                return ack
            } finally {
                database.endTransaction()
            }
        } finally {
            database.close()
        }
    }

    @Suppress("LongParameterList")
    private suspend fun joinInternal(
        roomBound: Boolean,
        roomId: String?,
        peerDeviceId: String,
        groupId: String,
        ref: String,
        welcome: ByteArray,
        ratchetTree: ByteArray,
    ): TrustedPairReceiver {
        val boundRoomId: String?
        if (roomBound) {
            val canonicalRoomId = roomId ?: throw TrustedPairJoinException()
            DeviceIdentityCrypto.requireCanonicalUuid(canonicalRoomId, "room ID")
            DeviceIdentityCrypto.requireCanonicalUuid(peerDeviceId, "peer device ID")
            DeviceIdentityCrypto.requireCanonicalUuid(groupId, "group ID")
            boundRoomId = canonicalRoomId
        } else {
            DeviceIdentityCrypto.requireCanonicalUuid(peerDeviceId, "peer device ID")
            DeviceIdentityCrypto.requireCanonicalUuid(groupId, "group ID")
            boundRoomId = null
        }
        requireCanonicalReference(ref)
        requireBounded(welcome, MAX_PAIR_WELCOME_BYTES, "welcome")
        requireBounded(ratchetTree, MAX_PAIR_RATCHET_TREE_BYTES, "ratchet tree")
        val welcomeCopy = welcome.copyOf()
        val treeCopy = ratchetTree.copyOf()

        try {
            checkSession()
            val identity = identityStore.load() ?: throw DeviceIdentityMissingException()
            checkOwnIdentity(identity)
            checkSession()
            val own = ownTrust.status(capturedSession)
            val peer = peerTrust.status(capturedSession)
            val ownAccepted = validateAcceptedSnapshot(own, accountId)
            val peerAccepted = validateAcceptedSnapshot(peer, peerUserId)
            val version = ownAccepted.version.toLong()
            checkSession()
            requireExactState(identity, own, peer)

            val scope = deviceIdentityStorageId(server, accountId).hexToByteArray()
            if (scope.size != 32 || scope.all { it == 0.toByte() }) throw TrustedPairJoinException()
            val journal = journalForDevice(identity.deviceId)
            if (journal.scopeId != KeyPackageJournalStorage.scopeId(server, accountId, identity.deviceId)) {
                throw TrustedPairJoinException()
            }
            val wrappingKeys = wrappingKeyStoreForDevice(identity.deviceId, journal.databaseFile)

            // Confirm a live pending row before withKey so a missing/corrupt
            // journal can never cause a replacement wrapping key to be issued.
            requireExactState(identity, own, peer)
            val pendingWire = journal.readPendingWire(ref, version)
            if (pendingWire == null) throw TrustedPairJoinException()
            pendingWire.fill(0)
            requireExactState(identity, own, peer)
            checkSession()

            var joined: PairSession? = null
            try {
                wrappingKeys.withKey { wrappingKey ->
                    requireExactState(identity, own, peer)
                    checkSession()
                    val sealed = journal.takeForWelcome(ref, version)
                    try {
                        requireExactState(identity, own, peer)
                        checkSession()
                        val session = try {
                            if (boundRoomId != null) {
                                joinRoomBoundPairSession(
                                    ownAccepted.stateJson,
                                    accountId,
                                    identity.deviceId,
                                    peerAccepted.stateJson,
                                    peerUserId,
                                    peerDeviceId,
                                    groupId,
                                    boundRoomId,
                                    sealed,
                                    wrappingKey,
                                    scope,
                                    ref,
                                    welcomeCopy,
                                    treeCopy,
                                )
                            } else {
                                joinPairSession(
                                    ownAccepted.stateJson,
                                    accountId,
                                    identity.deviceId,
                                    peerAccepted.stateJson,
                                    peerUserId,
                                    peerDeviceId,
                                    groupId,
                                    sealed,
                                    wrappingKey,
                                    scope,
                                    ref,
                                    welcomeCopy,
                                    treeCopy,
                                )
                            }
                        } catch (_: PairSessionException) {
                            throw TrustedPairJoinException()
                        }
                        joined = session
                        try {
                            requireExactState(identity, own, peer)
                            checkSession()
                        } catch (e: Throwable) {
                            joined = null
                            destroyQuietly(session)
                            throw e
                        }
                    } finally {
                        sealed.fill(0)
                    }
                }
            } catch (e: Throwable) {
                joined?.let {
                    joined = null
                    destroyQuietly(it)
                }
                throw e
            }

            val session = joined ?: throw TrustedPairJoinException()
            try {
                requireExactState(identity, own, peer)
                checkSession()
                if (boundRoomId != null) {
                    requireRoomBoundContext(
                        session = session,
                        selfStateJson = ownAccepted.stateJson,
                        peerStateJson = peerAccepted.stateJson,
                        expectedRoomId = boundRoomId,
                        expectedGroupId = groupId,
                        expectedSelfDeviceId = identity.deviceId,
                        reject = { throw TrustedPairJoinException() },
                    )
                    requireExactState(identity, own, peer)
                    checkSession()
                }
                val receiver = TrustedPairReceiver(
                    native = session,
                    selfStateJson = ownAccepted.stateJson,
                    peerStateJson = peerAccepted.stateJson,
                    checkState = { requireExactState(identity, own, peer) },
                    sendNative = { aad, plaintext ->
                        identityStore.sendMlsPair(
                            identity, session, ownAccepted.stateJson, peerAccepted.stateJson,
                            aad, plaintext, checkSession,
                        )
                    },
                    sendEnvelopeNative = { clientMessageId, plaintext ->
                        identityStore.sendMlsPairEnvelope(
                            identity, session, ownAccepted.stateJson, peerAccepted.stateJson,
                            clientMessageId, plaintext, checkSession,
                        )
                    },
                    roomBound = boundRoomId != null,
                )
                joined = null
                return receiver
            } catch (e: Throwable) {
                destroyQuietly(session)
                throw e
            }
        } finally {
            welcomeCopy.fill(0)
            treeCopy.fill(0)
        }
    }

    internal suspend fun requireExactState(
        identity: DeviceIdentityMetadata,
        own: DeviceTrustSnapshot,
        peer: DeviceTrustSnapshot,
    ) {
        checkSession()
        val current = identityStore.load() ?: throw DeviceIdentityMismatchException()
        if (current != identity) throw DeviceIdentityMismatchException()
        checkOwnIdentity(current)
        checkSession()
        if (ownTrust.status(capturedSession) != own || peerTrust.status(capturedSession) != peer) {
            throw DeviceTrustConflictException()
        }
        checkSession()
    }

    private fun checkOwnIdentity(identity: DeviceIdentityMetadata) {
        if (identity.server != server ||
            identity.userId != accountId ||
            identity.state != DeviceIdentityState.REGISTERED
        ) {
            throw DeviceIdentityMismatchException()
        }
    }

    private fun validateAcceptedSnapshot(
        snapshot: DeviceTrustSnapshot,
        expectedUserId: String,
    ): DeviceTrustAccepted {
        if (snapshot.pending != null) throw DeviceTrustConflictException()
        val accepted = snapshot.accepted ?: throw DeviceTrustConflictException()
        val version = accepted.version
        if (version == 0uL || version > Long.MAX_VALUE.toULong()) {
            throw DeviceTrustConflictException()
        }
        if (accepted.stateJson.length !in 1..DEVICE_TRUST_MAX_JSON_BYTES) {
            throw DeviceTrustConflictException()
        }
        val fields = try {
            Json.parseToJsonElement(accepted.stateJson).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            throw DeviceTrustConflictException()
        }
        val user = fields["user_id"] as? JsonPrimitive
        if (user == null || !user.isString || user.content != expectedUserId) {
            throw DeviceTrustConflictException()
        }
        val stateVersion = fields["version"] as? JsonPrimitive
        if (stateVersion == null || stateVersion.isString || stateVersion.content != version.toString()) {
            throw DeviceTrustConflictException()
        }
        return accepted
    }

    private fun requireCanonicalReference(ref: String) {
        if (ref.length != 64 || ref.all { it == '0' } ||
            ref.any { it !in '0'..'9' && it !in 'a'..'f' }
        ) {
            throw TrustedPairJoinException()
        }
    }

    private fun requireBounded(bytes: ByteArray, max: Int, field: String) {
        if (bytes.isEmpty() || bytes.size > max) {
            throw IllegalArgumentException("invalid $field")
        }
    }

    private fun destroyQuietly(session: PairSession) {
        runCatching { session.destroy() }
    }
}

internal class TrustedPairReceiver internal constructor(
    private val native: PairSession,
    private val selfStateJson: String,
    private val peerStateJson: String,
    private val checkState: suspend () -> Unit,
    private val sendNative: suspend (ByteArray, ByteArray) -> ByteArray,
    private val sendEnvelopeNative: suspend (String, ByteArray) -> ByteArray,
    private val roomBound: Boolean,
) {
    private val mutex = Mutex()
    private var closed = false

    suspend fun roomBoundContext(): TrustedPairRoomBoundContext =
        mutex.withLock {
            if (closed || !roomBound) throw TrustedPairJoinException()
            try {
                checkState()
            } catch (e: Throwable) {
                destroyLocked()
                throw e
            }
            val context = try {
                native.roomBoundContext(selfStateJson, peerStateJson)
            } catch (_: PairSessionException) {
                throw TrustedPairJoinException()
            }
            try {
                checkState()
            } catch (e: Throwable) {
                destroyLocked()
                throw e
            }
            TrustedPairRoomBoundContext(
                roomId = context.roomId,
                groupId = context.groupId,
                epoch = context.epoch,
                selfDeviceId = context.selfDeviceId,
            )
        }

    suspend fun decrypt(aad: ByteArray, ciphertext: ByteArray): ByteArray {
        if (aad.isEmpty() || aad.size > MAX_PAIR_AAD_BYTES ||
            ciphertext.isEmpty() || ciphertext.size > MAX_PAIR_CIPHERTEXT_BYTES
        ) {
            throw TrustedPairJoinException()
        }
        val aadCopy = aad.copyOf()
        val ciphertextCopy = ciphertext.copyOf()
        try {
            return mutex.withLock {
                if (closed) throw TrustedPairJoinException()
                try {
                    checkState()
                } catch (e: Throwable) {
                    destroyLocked()
                    throw e
                }
                val plaintext = try {
                    native.decrypt(selfStateJson, peerStateJson, aadCopy, ciphertextCopy)
                } catch (_: PairSessionException) {
                    throw TrustedPairJoinException()
                }
                try {
                    checkState()
                } catch (e: Throwable) {
                    plaintext.fill(0)
                    destroyLocked()
                    throw e
                }
                plaintext
            }
        } finally {
            aadCopy.fill(0)
            ciphertextCopy.fill(0)
        }
    }

    suspend fun send(aad: ByteArray, plaintext: ByteArray): ByteArray {
        if (aad.isEmpty() || aad.size > MAX_PAIR_AAD_BYTES ||
            plaintext.isEmpty() || plaintext.size > MAX_PAIR_PLAINTEXT_BYTES
        ) throw TrustedPairJoinException()
        val aadCopy = aad.copyOf()
        val plaintextCopy = plaintext.copyOf()
        try {
            return mutex.withLock {
                if (closed) throw TrustedPairJoinException()
                var ciphertext: ByteArray? = null
                try {
                    checkState()
                    val result = sendNative(aadCopy, plaintextCopy)
                    ciphertext = result
                    checkState()
                    ciphertext = null
                    result
                } catch (e: Throwable) {
                    ciphertext?.fill(0)
                    destroyLocked()
                    if (e is PairSessionException) throw TrustedPairJoinException()
                    throw e
                }
            }
        } finally {
            aadCopy.fill(0)
            plaintextCopy.fill(0)
        }
    }

    suspend fun sendEnvelope(clientMessageId: String, plaintext: ByteArray): ByteArray {
        if (!DeviceIdentityCrypto.isCanonicalUuid(clientMessageId) ||
            plaintext.isEmpty() || plaintext.size > MAX_PAIR_PLAINTEXT_BYTES
        ) throw TrustedPairJoinException()
        val plaintextCopy = plaintext.copyOf()
        try {
            return mutex.withLock {
                if (closed || !roomBound) throw TrustedPairJoinException()
                var envelope: ByteArray? = null
                try {
                    checkState()
                    val result = sendEnvelopeNative(clientMessageId, plaintextCopy)
                    envelope = result
                    checkState()
                    envelope = null
                    result
                } catch (e: Throwable) {
                    envelope?.fill(0)
                    destroyLocked()
                    if (e is PairSessionException) throw TrustedPairJoinException()
                    throw e
                }
            }
        } finally {
            plaintextCopy.fill(0)
        }
    }

    suspend fun decryptEnvelope(expectedClientMessageId: String, envelope: ByteArray): ByteArray {
        if (!DeviceIdentityCrypto.isCanonicalUuid(expectedClientMessageId) ||
            envelope.isEmpty() || envelope.size > MAX_PAIR_ENVELOPE_BYTES
        ) throw TrustedPairJoinException()
        val envelopeCopy = envelope.copyOf()
        try {
            return mutex.withLock {
                if (closed || !roomBound) throw TrustedPairJoinException()
                try {
                    checkState()
                } catch (e: Throwable) {
                    destroyLocked()
                    throw e
                }
                val plaintext = try {
                    native.decryptEnvelope(
                        selfStateJson,
                        peerStateJson,
                        expectedClientMessageId,
                        envelopeCopy,
                    )
                } catch (_: PairSessionException) {
                    throw TrustedPairJoinException()
                }
                try {
                    checkState()
                } catch (e: Throwable) {
                    plaintext.fill(0)
                    destroyLocked()
                    throw e
                }
                plaintext
            }
        } finally {
            envelopeCopy.fill(0)
        }
    }

    suspend fun close() {
        mutex.withLock { destroyLocked() }
    }

    private fun destroyLocked() {
        if (!closed) {
            closed = true
            native.destroy()
        }
    }
}

internal fun trustedPairJoinForSession(
    context: Context,
    sessions: SessionManager,
    session: SessionState.SignedIn,
    peerUserId: String,
): TrustedPairJoinManager {
    val server = DeviceIdentityCrypto.requireCanonicalServer(session.server.toString())
    val account = DeviceIdentityCrypto.requireCanonicalUuid(session.userId, "user ID")
    val peer = DeviceIdentityCrypto.requireCanonicalUuid(peerUserId, "peer user ID")
    if (peer == account) {
        throw DeviceIdentityMismatchException("pair peer must be a distinct account")
    }
    val api = SessionTrustApi(sessions, session)
    val checkSession = { api.assertCurrentSession(session) }
    return TrustedPairJoinManager(
        server = server,
        accountId = account,
        peerUserId = peer,
        capturedSession = session,
        identityStore = DeviceIdentityStorage.forAccount(context, server, account),
        ownTrust = trustForSession(context, sessions, session, account),
        peerTrust = trustForSession(context, sessions, session, peer),
        journalForDevice = { deviceId ->
            KeyPackageJournalStorage.open(
                context = context,
                server = server,
                account = account,
                deviceId = deviceId,
                checkSession = checkSession,
            )
        },
        wrappingKeyStoreForDevice = { deviceId, journalDatabaseFile ->
            DeviceIdentityStorage.keyPackageWrappingKeyStore(
                context = context,
                server = server,
                userId = account,
                deviceId = deviceId,
                journalDatabaseFile = journalDatabaseFile,
                checkSession = checkSession,
            )
        },
        checkSession = checkSession,
    )
}
