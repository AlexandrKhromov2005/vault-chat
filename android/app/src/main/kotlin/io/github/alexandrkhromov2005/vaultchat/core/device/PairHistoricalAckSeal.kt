package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import java.nio.ByteBuffer
import kotlinx.coroutines.CancellationException

/**
 * Exact protected context of a historical live ACK observation for a v3
 * generation-1 pending join. The intent digest already binds the canonical
 * participants, room/group/devices, trust, deployment/family and binding/ref/
 * manifest. Additional local state and identity digests bind this observation
 * to the exact authenticated pending native state, not just public metadata.
 * No nonce or secret, server-signed offline proof, or admission flag.
 */
internal data class PairHistoricalAckContext(
    val serverOrigin: String,
    val deployment: String,
    val family: String,
    val ownerUser: String,
    val recipientUser: String,
    val fields: PairDeliveryAckFields,
    val pairScopeDigest: String,
    val nativeScope: String,
    val localAckIdentity: String,
    val sealedStateDigest: String,
    val keyPackageWireDigest: String,
    val recipientFingerprint: String,
    val enrollmentDigest: String,
    val ownTrustDigest: String,
    val peerTrustDigest: String,
) {
    override fun toString() = "[historical ACK observation context]"
}

/**
 * Authenticated historical receipt envelope only. No journal writer, generic
 * acceptance API, state transition, or key generation. A ciphertext proves
 * only integrity under the local wrapping alias. Its receipt is the device's
 * own stable signature, NOT offline Auth evidence. The concrete live ACK
 * coordinator is the sole intended source of historical observation input.
 */
internal object PairHistoricalAckSeal {
    private const val PLAINTEXT_BYTES = 112
    private const val SEALED_BYTES = PLAINTEXT_BYTES + 12 + 16 // existing AES-GCM IV and tag
    private const val DAY_MICROS = 86_400_000_000L
    private fun reject(): Nothing = throw TrustedPairJoinException()

    private fun associatedData(c: PairHistoricalAckContext): ByteArray {
        DeviceIdentityCrypto.requireCanonicalServer(c.serverOrigin)
        val intent = PairDeliveryAckTranscript.expectedIntentDigest(c.fields, c.ownerUser, c.recipientUser, c.deployment, c.family)
        return "vault-chat/pair-ack-observation/v1".encodeToByteArray() + byteArrayOf(0) +
            PairDeliveryManifest.digest(DeviceIdentityCrypto.sha256Hex(c.serverOrigin.encodeToByteArray())) +
            PairDeliveryManifest.digest(intent) + PairDeliveryManifest.digest(c.pairScopeDigest) +
            PairDeliveryManifest.digest(c.nativeScope) + PairDeliveryManifest.digest(c.localAckIdentity) +
            PairDeliveryManifest.digest(c.sealedStateDigest) + PairDeliveryManifest.digest(c.keyPackageWireDigest) +
            PairDeliveryManifest.digest(c.recipientFingerprint) + PairDeliveryManifest.digest(c.enrollmentDigest) +
            PairDeliveryManifest.digest(c.ownTrustDigest) + PairDeliveryManifest.digest(c.peerTrustDigest) +
            ByteBuffer.allocate(16).putLong(1L).putLong(1L).array() // native generation and epoch
    }

    private fun signature(value: String): ByteArray {
        if (value.length != 128 || value.any { it !in '0'..'9' && it !in 'a'..'f' } || value.all { it == '0' }) reject()
        return value.hexToByteArray()
    }

    private fun encode(c: PairHistoricalAckContext, receipt: PairDeliveryAckReceipt, recipientKey: ByteArray): ByteArray {
        val stable = PairDeliveryAckTranscript.stableStatement(c.fields, c.ownerUser, c.recipientUser)
        if (recipientKey.size != 32 || DeviceIdentityCrypto.fingerprint(recipientKey) != c.recipientFingerprint ||
            receipt.binding != c.fields.binding || receipt.manifestDigest != c.fields.manifestDigest ||
            receipt.ackDigest != DeviceIdentityCrypto.sha256Hex(stable) ||
            receipt.acknowledgedAtMicros <= 0L || receipt.expiresAtMicros <= receipt.acknowledgedAtMicros ||
            receipt.expiresAtMicros - receipt.acknowledgedAtMicros > DAY_MICROS
        ) reject()
        val signature = signature(receipt.recipientSignature)
        try {
            if (!DeviceIdentityCrypto.verifyMessage(recipientKey, stable, signature)) reject()
            return ByteBuffer.allocate(PLAINTEXT_BYTES).put(PairDeliveryManifest.digest(receipt.ackDigest)).put(signature)
                .putLong(receipt.acknowledgedAtMicros).putLong(receipt.expiresAtMicros).array()
        } finally { signature.fill(0) }
    }

    /** Caller holds the exact existing pair owner/key guard. No ordinary encrypt fallback. */
    fun sealExisting(cipher: SessionCipher, context: PairHistoricalAckContext, receipt: PairDeliveryAckReceipt, recipientKey: ByteArray): ByteArray {
        val aad = associatedData(context)
        val plaintext = encode(context, receipt, recipientKey)
        try {
            val sealed = cipher.encryptExisting(plaintext, aad)
            if (sealed.size != SEALED_BYTES) { sealed.fill(0); reject() }
            return sealed
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { reject() }
        finally { plaintext.fill(0); aad.fill(0) }
    }

    /** Historical integrity read only; expiry/revocation never imply live admission. */
    fun openExisting(cipher: SessionCipher, context: PairHistoricalAckContext, sealed: ByteArray, recipientKey: ByteArray): PairDeliveryAckReceipt {
        if (sealed.size != SEALED_BYTES) reject()
        val aad = associatedData(context)
        var plaintext: ByteArray? = null
        try {
            val bytes = cipher.decrypt(sealed, aad).also { plaintext = it }
            if (bytes.size != PLAINTEXT_BYTES) reject()
            val b = ByteBuffer.wrap(bytes)
            val receipt = PairDeliveryAckReceipt(context.fields.binding, context.fields.manifestDigest, ByteArray(32).also { b.get(it) }.toHexString(),
                ByteArray(64).also { b.get(it) }.toHexString(), b.long, b.long)
            // Revalidate the exact semantic tuple and the recipient signature.
            val canonical = encode(context, receipt, recipientKey)
            try { if (!canonical.contentEquals(bytes)) reject() } finally { canonical.fill(0) }
            return receipt
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { reject() }
        finally { plaintext?.fill(0); aad.fill(0) }
    }
}
