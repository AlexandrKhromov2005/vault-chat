package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.nio.ByteBuffer

internal data class PairDeliveryReadChallenge(
    val deploymentId: String,
    val familyId: String,
    val roomId: String,
    val ownerUserId: String,
    val recipientUserId: String,
    val intentDigest: String,
    val nonce: String,
    val expiresAtMicros: Long,
)

/** Exact known binding only. This proof authenticates a READ, not native installation,
 * delivery discovery, acknowledgment, or authorization to send. No production caller. */
internal class PairDeliveryReadTranscript private constructor(
    val scope: PairDeliveryManifestScope,
    val receipt: PairDeliveryPublishReceipt,
    val provisionedOrigin: String,
    val challenge: PairDeliveryReadChallenge,
) {
    companion object {
        private fun reject(): Nothing = throw TrustedPairJoinException()
        private fun uuid(value: String): ByteArray {
            if (!DeviceIdentityCrypto.isCanonicalUuid(value)) reject()
            return value.replace("-", "").hexToByteArray()
        }
        fun build(scope: PairDeliveryManifestScope, receipt: PairDeliveryPublishReceipt, origin: ServerAddress,
            deployment: String, family: String, challenge: PairDeliveryReadChallenge, nowMicros: Long): PairDeliveryReadTranscript {
            if (!origin.url.isHttps || scope.ownerUserId == scope.recipientUserId || scope.ownerDeviceId == scope.recipientDeviceId ||
                scope.ownerTrust <= 0L || scope.recipientTrust <= 0L || challenge.deploymentId != deployment || challenge.familyId != family ||
                challenge.roomId != scope.roomId || challenge.ownerUserId != scope.ownerUserId || challenge.recipientUserId != scope.recipientUserId ||
                receipt.binding != scope.binding
            ) reject()
            PairDeliveryManifest.digest(scope.keyPackageWireDigest)
            PairDeliveryManifest.digest(challenge.nonce)
            PairDeliveryManifest.digest(challenge.intentDigest)
            val read = PairDeliveryReadTranscript(scope, receipt, origin.toString(), challenge)
            read.requireFresh(nowMicros)
            if (DeviceIdentityCrypto.sha256Hex(read.intentStatement()) != challenge.intentDigest) reject()
            return read
        }
    }

    private fun intentFields(): ByteArray = byteArrayOf(3, 2) +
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

    /** Exact response must match independently known publication and package
     * scope. Authenticated owner key comes from CURRENT accepted trust, not
     * this response. The verified copies must be wiped by the caller. */
    fun verifyManifest(input: PairDeliveryReadManifest, publishedAtMicros: Long, expiresAtMicros: Long,
        ownerKey: ByteArray, nowMicros: Long): PairDeliveryManifest.Verified {
        if (input.scope != scope || input.manifestDigest != receipt.manifestDigest ||
            publishedAtMicros != receipt.publishedAtMicros || expiresAtMicros != receipt.expiresAtMicros ||
            expiresAtMicros <= nowMicros || nowMicros < publishedAtMicros
        ) reject()
        return PairDeliveryManifest.Verified.verify(input, ownerKey)
    }
}
