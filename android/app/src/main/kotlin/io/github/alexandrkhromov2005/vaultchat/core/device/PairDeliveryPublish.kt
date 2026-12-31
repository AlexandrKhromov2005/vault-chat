package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.nio.ByteBuffer

internal data class PairDeliveryPublishChallenge(
    val deploymentId: String,
    val familyId: String,
    val roomId: String,
    val ownerUserId: String,
    val recipientUserId: String,
    val intentDigest: String,
    val nonce: String,
    val expiresAtMicros: Long,
)

internal data class PairDeliveryPublishReceipt(
    val binding: String,
    val manifestDigest: String,
    val publishedAtMicros: Long,
    val expiresAtMicros: Long,
)

/**
 * Owner-only private PUBLISH proof; built from actual bounded artifact bytes,
 * never an arbitrary stable statement or supplied manifest digest. Caller
 * must verify the live native room/group/epoch and current accepted trust
 * against the consumed binding. Neither this proof nor receipt admits an
 * application session or proves durable owner state. No production caller.
 */
internal class PairDeliveryPublishTranscript private constructor(
    val scope: PairDeliveryManifestScope,
    val provisionedOrigin: String,
    val boundExpiresAtMicros: Long,
    val challenge: PairDeliveryPublishChallenge,
    private val stable: ByteArray,
) {
    val manifestDigest: String = DeviceIdentityCrypto.sha256Hex(stable)

    companion object {
        private const val CHALLENGE_LIFETIME_MICROS = 60_000_000L
        private const val DAY_MICROS = 86_400_000_000L
        private fun reject(): Nothing = throw TrustedPairInitiationException()
        private fun uuid(value: String): ByteArray {
            if (!DeviceIdentityCrypto.isCanonicalUuid(value)) reject()
            return value.replace("-", "").hexToByteArray()
        }
        private fun digest(value: String): ByteArray {
            if (value.length != 64 || value.all { it == '0' } || value.any { it !in '0'..'9' && it !in 'a'..'f' }) reject()
            return value.hexToByteArray()
        }
        fun build(
            scope: PairDeliveryManifestScope,
            commit: ByteArray,
            welcome: ByteArray,
            tree: ByteArray,
            provisionedOrigin: ServerAddress,
            expectedDeploymentId: String,
            expectedFamilyId: String,
            boundExpiresAtMicros: Long,
            challenge: PairDeliveryPublishChallenge,
            nowMicros: Long,
        ): PairDeliveryPublishTranscript {
            if (!provisionedOrigin.url.isHttps || challenge.deploymentId != expectedDeploymentId || challenge.familyId != expectedFamilyId ||
                challenge.roomId != scope.roomId || challenge.ownerUserId != scope.ownerUserId || challenge.recipientUserId != scope.recipientUserId
            ) reject()
            val stable = PairDeliveryManifest.statement(scope, commit, welcome, tree)
            val transcript = PairDeliveryPublishTranscript(scope, provisionedOrigin.toString(), boundExpiresAtMicros, challenge, stable)
            transcript.requireFresh(nowMicros)
            digest(challenge.nonce)
            digest(challenge.intentDigest)
            if (DeviceIdentityCrypto.sha256Hex(transcript.intentStatement()) != challenge.intentDigest) reject()
            return transcript
        }
    }

    private fun intentFields(): ByteArray = byteArrayOf(2, 1) +
        uuid(challenge.deploymentId) + uuid(challenge.familyId) + uuid(scope.roomId) + uuid(scope.groupId) +
        uuid(scope.ownerUserId) + uuid(scope.ownerDeviceId) + uuid(scope.recipientUserId) + uuid(scope.recipientDeviceId) +
        ByteBuffer.allocate(16).putLong(scope.ownerTrust).putLong(scope.recipientTrust).array() +
        digest(scope.binding) + digest(scope.reference) + digest(manifestDigest)

    private fun intentStatement(): ByteArray =
        "vault-chat/mls-pair-device-intent/v1".encodeToByteArray() + byteArrayOf(0) + intentFields()

    fun stableStatement(): ByteArray = stable.copyOf()
    fun outerStatement(): ByteArray =
        "vault-chat/mls-pair-device-proof/v1".encodeToByteArray() + byteArrayOf(0) + digest(challenge.nonce) + intentFields()

    /** The send path must check the actual exact bounded outgoing artifact copy. */
    fun requireExactArtifacts(commit: ByteArray, welcome: ByteArray, tree: ByteArray) {
        if (!PairDeliveryManifest.statement(scope, commit, welcome, tree).contentEquals(stable)) reject()
    }

    fun requireFresh(nowMicros: Long) {
        if (nowMicros <= 0L || boundExpiresAtMicros <= nowMicros || boundExpiresAtMicros - nowMicros > DAY_MICROS ||
            challenge.expiresAtMicros <= nowMicros || challenge.expiresAtMicros - nowMicros > CHALLENGE_LIFETIME_MICROS ||
            challenge.expiresAtMicros > boundExpiresAtMicros) reject()
    }

    fun verifyReceipt(receipt: PairDeliveryPublishReceipt, nowMicros: Long) {
        if (receipt.binding != scope.binding || receipt.manifestDigest != manifestDigest || receipt.publishedAtMicros <= 0L ||
            receipt.publishedAtMicros > nowMicros || receipt.expiresAtMicros != boundExpiresAtMicros || receipt.expiresAtMicros <= nowMicros ||
            receipt.expiresAtMicros - receipt.publishedAtMicros !in 1L..DAY_MICROS) reject()
    }
}

/** Temporary signatures for the exact stable manifest and one fresh proof. */
internal class PairDeliveryPublishSignatures(val outer: ByteArray, val stable: ByteArray) {
    fun wipe() { outer.fill(0); stable.fill(0) }
}
