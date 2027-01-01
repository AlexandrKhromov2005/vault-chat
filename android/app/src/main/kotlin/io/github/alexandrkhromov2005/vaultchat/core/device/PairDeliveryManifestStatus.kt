package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.nio.ByteBuffer

internal data class PairDeliveryManifestStatusChallenge(
    val deploymentId: String,
    val familyId: String,
    val roomId: String,
    val ownerUserId: String,
    val recipientUserId: String,
    val intentDigest: String,
    val nonce: String,
    val expiresAtMicros: Long,
)

/** Exact known binding only. This proof authenticates an owner status observation, not native installation,
 * delivery discovery, acknowledgment, or authorization to send. No production caller. */
internal class PairDeliveryManifestStatusTranscript private constructor(
    val scope: PairDeliveryManifestScope,
    val receipt: PairDeliveryPublishReceipt,
    val provisionedOrigin: String,
    val challenge: PairDeliveryManifestStatusChallenge,
    private val startedAtMicros: Long,
) {
    companion object {
        private fun reject(): Nothing = throw TrustedPairJoinException()
        private fun uuid(value: String): ByteArray {
            if (!DeviceIdentityCrypto.isCanonicalUuid(value)) reject()
            return value.replace("-", "").hexToByteArray()
        }
        fun build(scope: PairDeliveryManifestScope, receipt: PairDeliveryPublishReceipt, origin: ServerAddress,
            deployment: String, family: String, challenge: PairDeliveryManifestStatusChallenge, nowMicros: Long): PairDeliveryManifestStatusTranscript {
            if (!origin.url.isHttps || scope.ownerUserId == scope.recipientUserId || scope.ownerDeviceId == scope.recipientDeviceId ||
                scope.ownerTrust <= 0L || scope.recipientTrust <= 0L || challenge.deploymentId != deployment || challenge.familyId != family ||
                challenge.roomId != scope.roomId || challenge.ownerUserId != scope.ownerUserId || challenge.recipientUserId != scope.recipientUserId ||
                receipt.binding != scope.binding
            ) reject()
            PairDeliveryManifest.digest(scope.keyPackageWireDigest)
            PairDeliveryManifest.digest(receipt.manifestDigest)
            PairDeliveryManifest.digest(scope.binding)
            PairDeliveryManifest.digest(scope.reference)
            PairDeliveryManifest.digest(challenge.nonce)
            PairDeliveryManifest.digest(challenge.intentDigest)
            val read = PairDeliveryManifestStatusTranscript(scope, receipt, origin.toString(), challenge, nowMicros)
            read.requireFresh(nowMicros)
            if (DeviceIdentityCrypto.sha256Hex(read.intentStatement()) != challenge.intentDigest) reject()
            return read
        }
    }

    val fields: PairDeliveryAckFields get() = PairDeliveryAckFields(scope.roomId, scope.groupId, scope.ownerDeviceId,
        scope.recipientDeviceId, scope.ownerTrust, scope.recipientTrust, scope.binding, scope.reference, receipt.manifestDigest)

    private fun intentFields(): ByteArray = byteArrayOf(6, 1) +
        uuid(challenge.deploymentId) + uuid(challenge.familyId) + uuid(scope.roomId) + uuid(scope.groupId) +
        uuid(scope.ownerUserId) + uuid(scope.ownerDeviceId) + uuid(scope.recipientUserId) + uuid(scope.recipientDeviceId) +
        ByteBuffer.allocate(16).putLong(scope.ownerTrust).putLong(scope.recipientTrust).array() +
        PairDeliveryManifest.digest(scope.binding) + PairDeliveryManifest.digest(scope.reference) + PairDeliveryManifest.digest(receipt.manifestDigest)

    private fun intentStatement(): ByteArray =
        "vault-chat/mls-pair-device-intent/v1".encodeToByteArray() + byteArrayOf(0) + intentFields()
    fun outerStatement(): ByteArray =
        "vault-chat/mls-pair-device-proof/v1".encodeToByteArray() + byteArrayOf(0) + PairDeliveryManifest.digest(challenge.nonce) + intentFields()

    fun requireFresh(nowMicros: Long) {
        if (nowMicros <= 0L || receipt.publishedAtMicros <= 0L || receipt.publishedAtMicros > nowMicros ||
            receipt.expiresAtMicros <= nowMicros || receipt.expiresAtMicros - receipt.publishedAtMicros > 86_400_000_000L ||
            challenge.expiresAtMicros <= nowMicros || challenge.expiresAtMicros - nowMicros > 60_000_000L ||
            challenge.expiresAtMicros > receipt.expiresAtMicros
        ) reject()
    }


    /** Snapshot validation only. The caller must independently obtain CURRENT
     * accepted trust and recheck it and the exact local session around any
     * eventual network operation. No receipt is permission or current consent. */
    fun verifyObservation(input: PairDeliveryManifestObservation, peer: DeviceTrustAccepted, nowMicros: Long) {
        requireFresh(nowMicros)
        if (input.fields != fields || input.ownerUserId != scope.ownerUserId || input.recipientUserId != scope.recipientUserId ||
            input.epoch != 1L || input.publishedAtMicros != receipt.publishedAtMicros ||
            input.expiresAtMicros != receipt.expiresAtMicros || input.observedAtMicros < startedAtMicros ||
            input.observedAtMicros < input.publishedAtMicros || input.observedAtMicros > nowMicros ||
            input.observedAtMicros >= challenge.expiresAtMicros || input.observedAtMicros >= input.expiresAtMicros ||
            peer.version != scope.recipientTrust.toULong()
        ) throw TrustedPairJoinException()
        val key = PairDeliveryManifest.activeDeviceKey(peer, scope.recipientUserId, scope.recipientDeviceId)
        try {
            when (input.phase) {
                PairManifestObservationPhase.PUBLISHED -> if (input.ack != null) throw TrustedPairJoinException()
                PairManifestObservationPhase.ACKNOWLEDGED -> {
                    val ack = input.ack ?: throw TrustedPairJoinException()
                    if (ack.binding != fields.binding || ack.manifestDigest != fields.manifestDigest ||
                        ack.expiresAtMicros != input.expiresAtMicros ||
                        ack.acknowledgedAtMicros < input.publishedAtMicros || ack.acknowledgedAtMicros > input.observedAtMicros ||
                        ack.recipientSignature.length != 128 || ack.recipientSignature.any { it !in '0'..'9' && it !in 'a'..'f' }
                    ) throw TrustedPairJoinException()
                    val statement = PairDeliveryAckTranscript.stableStatement(fields, scope.ownerUserId, scope.recipientUserId)
                    val signature = ack.recipientSignature.hexToByteArray()
                    try {
                        if (ack.ackDigest != DeviceIdentityCrypto.sha256Hex(statement) ||
                            !DeviceIdentityCrypto.verifyMessage(key, statement, signature)
                        ) throw TrustedPairJoinException()
                    } finally { statement.fill(0); signature.fill(0) }
                }
            }
        } finally { key.fill(0) }
    }
}

internal enum class PairManifestObservationPhase { PUBLISHED, ACKNOWLEDGED }

/** Verified by the typed owner transcript, not a local-state transition. */
internal data class PairDeliveryManifestObservation(
    val fields: PairDeliveryAckFields,
    val ownerUserId: String,
    val recipientUserId: String,
    val epoch: Long,
    val phase: PairManifestObservationPhase,
    val publishedAtMicros: Long,
    val observedAtMicros: Long,
    val expiresAtMicros: Long,
    val ack: PairDeliveryAckReceipt?,
)
