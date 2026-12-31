package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import io.github.alexandrkhromov2005.vaultchat.core.session.UnreadableSessionException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.junit.Assert.*
import org.junit.Test

/** Separate synthetic provider: ordinary provision may create an alias,
 * existing-only seal/decrypt never do, even after destroy. No hardware claim. */
internal class SyntheticHistoricalReceiptCipher : SessionCipher {
    private var key: SecretKey? = null
    var ordinaryEncryptCalls = 0
        private set
    var existingSealCalls = 0
        private set
    val hasKey: Boolean get() = key != null

    override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        ordinaryEncryptCalls++
        val existing = key ?: KeyGenerator.getInstance("AES", "SunJCE").apply { init(256) }.generateKey().also { key = it }
        return seal(existing, plaintext, associatedData)
    }

    override fun encryptExisting(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        existingSealCalls++
        return seal(key ?: throw UnreadableSessionException("synthetic alias absent"), plaintext, associatedData)
    }

    private fun seal(existing: SecretKey, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE")
        c.init(Cipher.ENCRYPT_MODE, existing, GCMParameterSpec(128, iv))
        c.updateAAD(aad)
        return iv + c.doFinal(plaintext)
    }

    override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
        if (ciphertext.size < 28) throw UnreadableSessionException("synthetic ciphertext too short")
        val c = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE")
        c.init(Cipher.DECRYPT_MODE, key ?: throw UnreadableSessionException("synthetic alias absent"), GCMParameterSpec(128, ciphertext, 0, 12))
        c.updateAAD(associatedData)
        return c.doFinal(ciphertext, 12, ciphertext.size - 12)
    }

    override fun destroyKey() { key = null }
}

class PairHistoricalAckSealTest {
    private val owner = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val recipient = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val fields = PairDeliveryAckFields("00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b1",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01", 3, 7, "11".repeat(32), "22".repeat(32),"33".repeat(32))
    private fun fixture(): Triple<PairHistoricalAckContext,PairDeliveryAckReceipt,ByteArray> {
        val seed = ByteArray(32){9}
        val key = DeviceIdentityCrypto.derivePublicKey(seed)
        val c = PairHistoricalAckContext("https://vault.example", "00000000-0000-4000-8000-0000000000d1",
            "00000000-0000-4000-8000-0000000000f1", owner, recipient, fields,
            "44".repeat(32), "55".repeat(32), "66".repeat(32), "77".repeat(32), "88".repeat(32),
            DeviceIdentityCrypto.fingerprint(key), "99".repeat(32), "aa".repeat(32), "bb".repeat(32))
        val statement = PairDeliveryAckTranscript.stableStatement(fields,owner,recipient)
        val sig = try { DeviceIdentityCrypto.signMessage(statement,seed) } finally { seed.fill(0) }
        val receipt = try { PairDeliveryAckReceipt(fields.binding,fields.manifestDigest,DeviceIdentityCrypto.sha256Hex(statement),
            sig.toHexString(),1_700_000_000_000_000L,1_700_000_001_000_000L) } finally { sig.fill(0) }
        return Triple(c,receipt,key)
    }

    @Test fun exactHistoricalRoundTripAndScopeTamperDenied() {
        val (context,receipt,key) = fixture()
        val cipher = SyntheticHistoricalReceiptCipher()
        cipher.encrypt(byteArrayOf(1),byteArrayOf(2)).fill(0) // existing wrapping alias only
        val sealed = PairHistoricalAckSeal.sealExisting(cipher,context,receipt,key)
        val again = PairHistoricalAckSeal.sealExisting(cipher,context,receipt,key)
        try {
            assertEquals(140,sealed.size)
            assertFalse(sealed.contentEquals(again))
            assertEquals(receipt,PairHistoricalAckSeal.openExisting(cipher,context,sealed,key))
            assertEquals(receipt,PairHistoricalAckSeal.openExisting(cipher,context,again,key))
            assertEquals(1,cipher.ordinaryEncryptCalls)
            for (changed in listOf(context.copy(family=fields.groupId),context.copy(deployment=fields.roomId),
                context.copy(serverOrigin="https://other.example"),context.copy(pairScopeDigest="cc".repeat(32)),
                context.copy(localAckIdentity="cc".repeat(32)),context.copy(nativeScope="cc".repeat(32)),
                context.copy(sealedStateDigest="cc".repeat(32)), context.copy(keyPackageWireDigest="cc".repeat(32)),
                context.copy(enrollmentDigest="cc".repeat(32)),context.copy(peerTrustDigest="cc".repeat(32)),
                context.copy(ownTrustDigest="cc".repeat(32)),context.copy(recipientFingerprint="cc".repeat(32)),
                context.copy(fields=fields.copy(reference="cc".repeat(32))))) {
                assertThrows(TrustedPairJoinException::class.java) { PairHistoricalAckSeal.openExisting(cipher,changed,sealed,key) }
            }
            assertThrows(TrustedPairJoinException::class.java) { PairHistoricalAckSeal.openExisting(cipher,context,sealed,ByteArray(32){1}) }
            val bad = sealed.copyOf().also { it[it.lastIndex]=(it.last().toInt() xor 1).toByte() }
            try { assertThrows(TrustedPairJoinException::class.java) { PairHistoricalAckSeal.openExisting(cipher,context,bad,key) } }
            finally { bad.fill(0) }
        } finally { sealed.fill(0);again.fill(0);cipher.destroyKey() }
    }

    @Test fun missingOrDestroyedAliasNeverProvisionedAndForgedTupleDenied() {
        val (context,receipt,key) = fixture()
        val cipher = SyntheticHistoricalReceiptCipher()
        assertThrows(TrustedPairJoinException::class.java) { PairHistoricalAckSeal.sealExisting(cipher,context,receipt,key) }
        assertFalse(cipher.hasKey);assertEquals(0,cipher.ordinaryEncryptCalls)
        cipher.encrypt(byteArrayOf(1),byteArrayOf(2)).fill(0)
        for (invalid in listOf(receipt.copy(binding="cc".repeat(32)),receipt.copy(manifestDigest="cc".repeat(32)),
            receipt.copy(ackDigest="cc".repeat(32)),receipt.copy(recipientSignature="cc".repeat(64)),
            receipt.copy(expiresAtMicros=receipt.acknowledgedAtMicros))) {
            assertThrows(TrustedPairJoinException::class.java) { PairHistoricalAckSeal.sealExisting(cipher,context,invalid,key) }
        }
        val sealed = PairHistoricalAckSeal.sealExisting(cipher,context,receipt,key)
        cipher.destroyKey()
        try {
            assertThrows(TrustedPairJoinException::class.java) { PairHistoricalAckSeal.openExisting(cipher,context,sealed,key) }
            assertThrows(TrustedPairJoinException::class.java) { PairHistoricalAckSeal.sealExisting(cipher,context,receipt,key) }
            assertFalse(cipher.hasKey);assertEquals(1,cipher.ordinaryEncryptCalls)
        } finally { sealed.fill(0) }
    }
}
