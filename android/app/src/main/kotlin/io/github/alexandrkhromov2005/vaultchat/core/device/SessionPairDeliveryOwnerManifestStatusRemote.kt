package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.NotRepeatable
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState

/** Private isolated acceptance only. Independently provisioned origin, deployment
 * and family are never inferred from the challenge or an unverified token.
 * The result is a historical observation, not current consent or permission.
 * No production provisioning or caller; no retry or journal mutation. */
internal class SessionPairDeliveryOwnerManifestStatusRemote(
    private val sessionManager: SessionManager,
    private val captured: SessionState.SignedIn,
    private val origin: ServerAddress,
    private val deployment: String,
    private val family: String,
) {
    init {
        require(origin.url.isHttps && captured.server == origin)
        require(DeviceIdentityCrypto.isCanonicalUuid(deployment))
        require(DeviceIdentityCrypto.isCanonicalUuid(family))
        requireCurrent()
    }

    private fun requireCurrent() {
        if (sessionManager.state.value !== captured || captured.server != origin) throw TrustedPairJoinException()
    }

    /** Local accepted trust snapshots must be exactly unchanged throughout.
     * Auth independently checks live server trust/membership/session. A local
     * snapshot is not proof of freshness or cross-service atomicity. Caller
     * must independently authenticate existing-only v5 state before/after. */
    @Suppress("LongParameterList")
    suspend fun observeOnce(
        scope: PairDeliveryManifestScope,
        prior: PairDeliveryPublishReceipt,
        identityStore: EncryptedFileDeviceIdentityStore,
        identity: DeviceIdentityMetadata,
        ownTrust: DeviceTrustManager,
        peerTrust: DeviceTrustManager,
        nowMicros: () -> Long,
    ): PairDeliveryManifestObservation {
        requireCurrent()
        if (scope.ownerUserId != captured.userId || identity.server != origin.toString() ||
            identity.state != DeviceIdentityState.REGISTERED || identity.userId != scope.ownerUserId ||
            identity.deviceId != scope.ownerDeviceId || prior.binding != scope.binding ||
            scope.ownerUserId == scope.recipientUserId || scope.ownerDeviceId == scope.recipientDeviceId
        ) throw TrustedPairJoinException()
        val own = ownTrust.status(captured)
        val peer = peerTrust.status(captured)
        val ownAccepted = own.accepted ?: throw TrustedPairJoinException()
        val peerAccepted = peer.accepted ?: throw TrustedPairJoinException()
        if (own.pending != null || peer.pending != null || scope.ownerTrust <= 0L || scope.recipientTrust <= 0L ||
            ownAccepted.version != scope.ownerTrust.toULong() || peerAccepted.version != scope.recipientTrust.toULong()
        ) throw TrustedPairJoinException()
        val ownerKey = PairDeliveryManifest.activeDeviceKey(ownAccepted, scope.ownerUserId, scope.ownerDeviceId)
        try {
            if (!ownerKey.contentEquals(identity.publicKey)) throw TrustedPairJoinException()
        } finally { ownerKey.fill(0) }
        PairDeliveryManifest.activeDeviceKey(peerAccepted, scope.recipientUserId, scope.recipientDeviceId).fill(0)
        PairDeliveryManifest.digest(scope.keyPackageWireDigest)
        fun requirePrior() {
            val now = nowMicros()
            if (now <= 0L || prior.publishedAtMicros <= 0L || prior.publishedAtMicros > now ||
                prior.expiresAtMicros <= now || prior.expiresAtMicros - prior.publishedAtMicros > 86_400_000_000L
            ) throw TrustedPairJoinException()
        }
        suspend fun gate() {
            requireCurrent()
            if (ownTrust.status(captured) != own || peerTrust.status(captured) != peer || identityStore.load() != identity) {
                throw TrustedPairJoinException()
            }
            requireCurrent()
            requirePrior()
        }
        val fields = PairDeliveryAckFields(scope.roomId, scope.groupId, scope.ownerDeviceId, scope.recipientDeviceId,
            scope.ownerTrust, scope.recipientTrust, scope.binding, scope.reference, prior.manifestDigest)
        gate()
        val challenge = sessionManager.authorizedOnce(captured) { authorization ->
            gate()
            pairDeliveryOwnerManifestStatusChallenge(authorization, PairDeliveryAckWire.challengeRequest(fields), NotRepeatable)
        }.body.use(PairDeliveryAckWire::ownerStatusChallenge)
        gate()
        val transcript = PairDeliveryManifestStatusTranscript.build(scope, prior, origin, deployment, family, challenge, nowMicros())
        val signature = identityStore.signDeliveryManifestStatus(identity, transcript, ::requireCurrent, nowMicros)
        try {
            gate()
            val result = sessionManager.authorizedOnce(captured) { authorization ->
                gate()
                transcript.requireFresh(nowMicros())
                pairDeliveryOwnerManifestStatus(authorization, PairDeliveryAckWire.ownerStatusRequest(transcript, signature), NotRepeatable)
            }.body.use(PairDeliveryAckWire::ownerStatus)
            gate()
            transcript.verifyObservation(result, peerAccepted, nowMicros())
            gate()
            transcript.requireFresh(nowMicros())
            return result
        } finally { signature.fill(0) }
    }
}
