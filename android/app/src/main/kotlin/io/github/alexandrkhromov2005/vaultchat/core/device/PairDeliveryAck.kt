package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.nio.ByteBuffer

/** The private network request carries no client-selected account, role or session. */
internal data class PairDeliveryAckFields(
    val roomId: String,
    val groupId: String,
    val ownerDeviceId: String,
    val recipientDeviceId: String,
    val ownerTrust: Long,
    val recipientTrust: Long,
    val binding: String,
    val reference: String,
    val manifestDigest: String,
)

internal data class PairDeliveryAckChallenge(
    val deploymentId: String,
    val familyId: String,
    val roomId: String,
    val ownerUserId: String,
    val recipientUserId: String,
    val intentDigest: String,
    val nonce: String,
    val expiresAtMicros: Long,
)

internal data class PairDeliveryAckSubmission(
    val fields: PairDeliveryAckFields,
    val nonce: String,
    val proofSignature: String,
    val recipientSignature: String,
)

/** Only the server's committed registered-device signature receipt, not MLS acceptance. */
internal data class PairDeliveryAckReceipt(
    val binding: String,
    val manifestDigest: String,
    val ackDigest: String,
    val recipientSignature: String,
    val acknowledgedAtMicros: Long,
    val expiresAtMicros: Long,
)

/**
 * Unactivated typed transport seam. There is deliberately no supplied HTTP
 * implementation, URL, public route or UI caller. A future adapter must bind
 * the expected deployment to independently authenticated server identity,
 * use the captured SessionManager session, and use authorizedOnce for both
 * calls. The beforeSend gate belongs INSIDE the actual submit authorizedOnce
 * callback after credentials are obtained, never before a possible refresh.
 * No retry/fallback with the same nonce, even on ambiguous outcome.
 */
internal interface PairDeliveryAckRemote {
    val serverOrigin: String
    val expectedDeploymentId: String
    suspend fun issueChallengeOnce(session: SessionState.SignedIn, fields: PairDeliveryAckFields): PairDeliveryAckChallenge
    suspend fun submitOnce(
        session: SessionState.SignedIn,
        submission: PairDeliveryAckSubmission,
        beforeSend: suspend () -> Unit,
    ): PairDeliveryAckReceipt
}

/** Single exact typed ACK transcript, independent of the receipt supplied by Auth. */
internal class PairDeliveryAckTranscript private constructor(
    val fields: PairDeliveryAckFields,
    val ownerUserId: String,
    val recipientUserId: String,
    val challenge: PairDeliveryAckChallenge,
) {
    companion object {
        private const val CHALLENGE_LIFETIME_MICROS = 60_000_000L
        private const val MAX_DELIVERY_LIFETIME_MICROS = 86_400_000_000L
        private fun reject(): Nothing = throw TrustedPairJoinException()
        private fun uuid(value: String): ByteArray {
            if (!DeviceIdentityCrypto.isCanonicalUuid(value)) reject()
            return value.replace("-", "").hexToByteArray()
        }
        private fun interval(start: Long, end: Long, max: Long): Boolean =
            start > 0L && end > start && end - start <= max

        fun build(
            fields: PairDeliveryAckFields,
            owner: String,
            recipient: String,
            challenge: PairDeliveryAckChallenge,
            expectedDeploymentId: String,
            nowMicros: Long,
        ): PairDeliveryAckTranscript {
            if (owner == recipient || fields.ownerDeviceId == fields.recipientDeviceId ||
                fields.ownerTrust <= 0L || fields.recipientTrust <= 0L ||
                challenge.deploymentId != expectedDeploymentId || challenge.roomId != fields.roomId ||
                challenge.ownerUserId != owner || challenge.recipientUserId != recipient
            ) reject()
            uuid(expectedDeploymentId)
            val transcript = PairDeliveryAckTranscript(fields, owner, recipient, challenge)
            transcript.requireFresh(nowMicros)
            PairDeliveryManifest.digest(challenge.nonce)
            PairDeliveryManifest.digest(challenge.intentDigest)
            if (DeviceIdentityCrypto.sha256Hex(transcript.intentStatement()) != challenge.intentDigest) reject()
            return transcript
        }

        private fun ids(fields: PairDeliveryAckFields, owner: String, recipient: String): ByteArray =
            uuid(fields.roomId) + uuid(fields.groupId) + uuid(owner) + uuid(fields.ownerDeviceId) +
                uuid(recipient) + uuid(fields.recipientDeviceId)

        private fun trust(fields: PairDeliveryAckFields, owner: String, recipient: String): ByteArray {
            if (fields.ownerTrust <= 0L || fields.recipientTrust <= 0L ||
                owner == recipient || fields.ownerDeviceId == fields.recipientDeviceId
            ) reject()
            return ByteBuffer.allocate(16).putLong(fields.ownerTrust).putLong(fields.recipientTrust).array()
        }

        /** Existing canonical stable ACK, independently reconstructible without a challenge. */
        internal fun stableStatement(fields: PairDeliveryAckFields, owner: String, recipient: String): ByteArray =
            "vault-chat/mls-pair-delivery-ack/v1".encodeToByteArray() + byteArrayOf(0) +
                PairDeliveryManifest.digest(fields.binding) + PairDeliveryManifest.digest(fields.manifestDigest) +
                ids(fields, owner, recipient) + trust(fields, owner, recipient) +
                ByteBuffer.allocate(8).putLong(1L).array() + PairDeliveryManifest.digest(fields.reference)

        /** Fixed recipient ACK intent for trusted test/server challenge comparison. */
        fun expectedIntentDigest(
            fields: PairDeliveryAckFields,
            owner: String,
            recipient: String,
            deploymentId: String,
            familyId: String,
        ): String = DeviceIdentityCrypto.sha256Hex(
            PairDeliveryAckTranscript(
                fields, owner, recipient,
                PairDeliveryAckChallenge(deploymentId, familyId, fields.roomId, owner, recipient, "", "", 0L),
            ).intentStatement(),
        )
    }

    private fun ids(): ByteArray = ids(fields, ownerUserId, recipientUserId)
    private fun trust(): ByteArray = trust(fields, ownerUserId, recipientUserId)

    /** Go pairtranscript AckStatement: epoch fixed to initial 1. */
    fun stableStatement(): ByteArray = stableStatement(fields, ownerUserId, recipientUserId)

    private fun intentFields(): ByteArray =
        byteArrayOf(4, 2) + uuid(challenge.deploymentId) + uuid(challenge.familyId) + ids() + trust() +
            PairDeliveryManifest.digest(fields.binding) + PairDeliveryManifest.digest(fields.reference) +
            PairDeliveryManifest.digest(fields.manifestDigest)

    private fun intentStatement(): ByteArray =
        "vault-chat/mls-pair-device-intent/v1".encodeToByteArray() + byteArrayOf(0) + intentFields()

    fun outerStatement(): ByteArray =
        "vault-chat/mls-pair-device-proof/v1".encodeToByteArray() + byteArrayOf(0) +
            PairDeliveryManifest.digest(challenge.nonce) + intentFields()

    fun requireFresh(nowMicros: Long) {
        if (!interval(nowMicros, challenge.expiresAtMicros, CHALLENGE_LIFETIME_MICROS)) reject()
    }

    fun verifyReceipt(receipt: PairDeliveryAckReceipt, submittedSignature: String, nowMicros: Long) {
        if (receipt.binding != fields.binding || receipt.manifestDigest != fields.manifestDigest ||
            receipt.ackDigest != DeviceIdentityCrypto.sha256Hex(stableStatement()) ||
            submittedSignature.length != 128 || submittedSignature.any { it !in '0'..'9' && it !in 'a'..'f' } ||
            receipt.recipientSignature != submittedSignature || receipt.acknowledgedAtMicros > nowMicros ||
            receipt.expiresAtMicros <= nowMicros ||
            !interval(receipt.acknowledgedAtMicros, receipt.expiresAtMicros, MAX_DELIVERY_LIFETIME_MICROS)
        ) reject()
    }
}

/** Temporary device signatures for this exact private submit only. */
internal class PairDeliveryAckSignatures(val outer: ByteArray, val stable: ByteArray) {
    fun wipe() { outer.fill(0); stable.fill(0) }
}
