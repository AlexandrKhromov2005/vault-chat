package io.github.alexandrkhromov2005.vaultchat.core.device

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Canonical Ed25519 enrollment statement and key operations for device
 * identity. Uses BouncyCastle's lightweight classes directly so no JCA
 * provider is registered.
 */
object DeviceIdentityCrypto {
    const val ENROLLMENT_DOMAIN = "vault-device-enroll-v1"
    const val ENROLLMENT_AUDIENCE = "vault-chat-auth"
    const val ALGORITHM = "ed25519"
    const val CHALLENGE_BYTES = 32
    const val PUBLIC_KEY_BYTES = 32
    const val SIGNATURE_BYTES = 64
    const val SEED_BYTES = 32
    const val MAX_STATEMENT_BYTES = 2048
    const val MAX_AUDIENCE_BYTES = 512
    const val MAX_SERVER_BYTES = 512

    private const val FIELD_LENGTH_BYTES = 4
    private const val ZERO_UUID = "00000000-0000-0000-0000-000000000000"
    private val UUID_PATTERN = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

    fun isCanonicalUuid(value: String): Boolean = value != ZERO_UUID && UUID_PATTERN.matches(value)

    fun requireCanonicalUuid(value: String, label: String = "UUID"): String {
        require(isCanonicalUuid(value)) { "invalid $label" }
        return value
    }

    fun requireCanonicalServer(server: String): String {
        require(server.isNotEmpty()) { "invalid server" }
        strictUtf8(server, MAX_SERVER_BYTES, "server")
        return server
    }

    /**
     * Encodes the domain-separated statement signed during enrollment:
     * `"vault-device-enroll-v1" || field(audience) || field(user_uuid) ||
     * field(device_uuid) || field("ed25519") || field(challenge[32]) ||
     * field(public_key[32])`, where `field(b) = uint32_be(len(b)) || b`.
     * [audience] defaults to the fixed Auth issuer identity; callers of the
     * enrollment flow must not supply another value.
     */
    fun canonicalEnrollmentStatement(
        userId: String,
        deviceId: String,
        challenge: ByteArray,
        publicKey: ByteArray,
        audience: String = ENROLLMENT_AUDIENCE,
    ): ByteArray {
        require(audience.isNotEmpty()) { "invalid audience" }
        val audienceBytes = strictUtf8(audience, MAX_AUDIENCE_BYTES, "audience")
        requireCanonicalUuid(userId, "user ID")
        requireCanonicalUuid(deviceId, "device ID")
        require(challenge.size == CHALLENGE_BYTES) { "invalid challenge" }
        require(publicKey.size == PUBLIC_KEY_BYTES) { "invalid public key" }

        val fields = arrayOf(
            audienceBytes,
            userId.encodeToByteArray(),
            deviceId.encodeToByteArray(),
            ALGORITHM.encodeToByteArray(),
            challenge,
            publicKey,
        )
        val domain = ENROLLMENT_DOMAIN.encodeToByteArray()
        val total = domain.size + fields.sumOf { FIELD_LENGTH_BYTES + it.size }
        require(total <= MAX_STATEMENT_BYTES) { "enrollment statement too large" }
        val statement = ByteArray(total)
        domain.copyInto(statement, 0)
        var offset = domain.size
        for (field in fields) {
            val length = field.size
            statement[offset] = (length ushr 24).toByte()
            statement[offset + 1] = (length ushr 16).toByte()
            statement[offset + 2] = (length ushr 8).toByte()
            statement[offset + 3] = length.toByte()
            offset += FIELD_LENGTH_BYTES
            field.copyInto(statement, offset)
            offset += length
        }
        return statement
    }

    /** Signs an arbitrary bounded message; empty messages are allowed for RFC 8032 vectors. */
    fun signMessage(message: ByteArray, seed: ByteArray): ByteArray {
        require(seed.size == SEED_BYTES) { "invalid seed" }
        require(message.size <= MAX_STATEMENT_BYTES) { "message too large" }
        return signTrustPayload(message, seed)
    }

    internal fun signTrustPayload(message: ByteArray, seed: ByteArray): ByteArray {
        require(seed.size == SEED_BYTES && message.size <= DEVICE_TRUST_MAX_WIRE_BYTES)
        val privateKey = Ed25519PrivateKeyParameters(seed, 0)
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        if (message.isNotEmpty()) signer.update(message, 0, message.size)
        val signature = signer.generateSignature()
        require(signature.size == SIGNATURE_BYTES) { "invalid signature" }
        return signature
    }

    fun verifyMessage(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_BYTES || signature.size != SIGNATURE_BYTES ||
            message.size > MAX_STATEMENT_BYTES
        ) {
            return false
        }
        return try {
            val signer = Ed25519Signer()
            signer.init(false, Ed25519PublicKeyParameters(publicKey, 0))
            if (message.isNotEmpty()) signer.update(message, 0, message.size)
            signer.verifySignature(signature)
        } catch (_: RuntimeException) {
            false
        }
    }

    fun signEnrollmentStatement(statement: ByteArray, seed: ByteArray): ByteArray {
        require(statement.isNotEmpty() && statement.size <= MAX_STATEMENT_BYTES) { "invalid enrollment statement" }
        return signMessage(statement, seed)
    }

    fun verifyEnrollmentStatement(publicKey: ByteArray, statement: ByteArray, signature: ByteArray): Boolean {
        if (statement.isEmpty() || statement.size > MAX_STATEMENT_BYTES) return false
        return verifyMessage(publicKey, statement, signature)
    }

    /** Signs an enrollment statement with the fixed audience for this key pair. */
    fun signEnrollment(
        userId: String,
        deviceId: String,
        challenge: ByteArray,
        publicKey: ByteArray,
        seed: ByteArray,
    ): ByteArray {
        val statement = canonicalEnrollmentStatement(userId, deviceId, challenge, publicKey)
        require(derivePublicKey(seed).contentEquals(publicKey)) { "public key does not match seed" }
        return signEnrollmentStatement(statement, seed)
    }

    fun derivePublicKey(seed: ByteArray): ByteArray {
        require(seed.size == SEED_BYTES) { "invalid seed" }
        return Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
    }

    fun generateSeed(random: SecureRandom = SecureRandom()): ByteArray =
        ByteArray(SEED_BYTES).also { random.nextBytes(it) }

    fun fingerprint(publicKey: ByteArray): String {
        require(publicKey.size == PUBLIC_KEY_BYTES) { "invalid public key" }
        return sha256Hex(publicKey)
    }

    internal fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val alphabet = "0123456789abcdef"
        val output = CharArray(digest.size * 2)
        for (index in digest.indices) {
            val value = digest[index].toInt() and 0xff
            output[index * 2] = alphabet[value ushr 4]
            output[index * 2 + 1] = alphabet[value and 0x0f]
        }
        return String(output)
    }

    private fun strictUtf8(value: String, maxBytes: Int, label: String): ByteArray {
        val bytes = value.encodeToByteArray()
        require(bytes.size <= maxBytes) { "invalid $label" }
        val decoded = try {
            bytes.decodeToString(throwOnInvalidSequence = true)
        } catch (_: Exception) {
            throw IllegalArgumentException("invalid $label")
        }
        require(decoded == value) { "invalid $label" }
        return bytes
    }
}
