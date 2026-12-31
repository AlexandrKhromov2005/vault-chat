package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.nio.ByteBuffer

/** Owner-only TAKE: Auth, never a caller, chooses the unknown recipient package. */
internal data class PairDeliveryTakeFields(
    val roomId: String,
    val groupId: String,
    val ownerDeviceId: String,
    val recipientDeviceId: String,
    val ownerTrust: Long,
    val recipientTrust: Long,
)

internal data class PairDeliveryTakeChallenge(
    val deploymentId: String,
    val familyId: String,
    val roomId: String,
    val ownerUserId: String,
    val recipientUserId: String,
    val intentDigest: String,
    val nonce: String,
    val expiresAtMicros: Long,
)

/**
 * Typed private proof only, not a local MLS state, receipt or permission to
 * send. Origin/deployment and expected active login family must be supplied
 * independently by an authenticated caller; never source them from a challenge.
 * No caller or production route is installed here.
 */
internal class PairDeliveryTakeTranscript private constructor(
    val fields: PairDeliveryTakeFields,
    val ownerUserId: String,
    val recipientUserId: String,
    val provisionedOrigin: String,
    val challenge: PairDeliveryTakeChallenge,
) {
    companion object {
        private const val CHALLENGE_LIFETIME_MICROS = 60_000_000L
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
            fields: PairDeliveryTakeFields,
            owner: String,
            recipient: String,
            provisionedOrigin: ServerAddress,
            expectedDeploymentId: String,
            expectedFamilyId: String,
            challenge: PairDeliveryTakeChallenge,
            nowMicros: Long,
        ): PairDeliveryTakeTranscript {
            if (!provisionedOrigin.url.isHttps || owner == recipient || fields.ownerDeviceId == fields.recipientDeviceId ||
                fields.ownerTrust <= 0L || fields.recipientTrust <= 0L ||
                challenge.deploymentId != expectedDeploymentId || challenge.familyId != expectedFamilyId ||
                challenge.roomId != fields.roomId || challenge.ownerUserId != owner || challenge.recipientUserId != recipient
            ) reject()
            val transcript = PairDeliveryTakeTranscript(fields, owner, recipient, provisionedOrigin.toString(), challenge)
            transcript.requireFresh(nowMicros)
            digest(challenge.nonce)
            digest(challenge.intentDigest)
            if (DeviceIdentityCrypto.sha256Hex(transcript.intentStatement()) != challenge.intentDigest) reject()
            return transcript
        }
    }

    private fun intentFields(): ByteArray = byteArrayOf(1, 1) +
        uuid(challenge.deploymentId) + uuid(challenge.familyId) + uuid(fields.roomId) + uuid(fields.groupId) +
        uuid(ownerUserId) + uuid(fields.ownerDeviceId) + uuid(recipientUserId) + uuid(fields.recipientDeviceId) +
        ByteBuffer.allocate(16).putLong(fields.ownerTrust).putLong(fields.recipientTrust).array() +
        // TAKE is the sole proof with no selected binding, reference or manifest.
        ByteArray(96)

    private fun intentStatement(): ByteArray =
        "vault-chat/mls-pair-device-intent/v1".encodeToByteArray() + byteArrayOf(0) + intentFields()

    fun outerStatement(): ByteArray =
        "vault-chat/mls-pair-device-proof/v1".encodeToByteArray() + byteArrayOf(0) + digest(challenge.nonce) + intentFields()

    fun requireFresh(nowMicros: Long) {
        if (nowMicros <= 0L || challenge.expiresAtMicros <= nowMicros ||
            challenge.expiresAtMicros - nowMicros > CHALLENGE_LIFETIME_MICROS
        ) reject()
    }
}
