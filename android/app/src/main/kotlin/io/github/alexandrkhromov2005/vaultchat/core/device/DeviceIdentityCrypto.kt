package io.github.alexandrkhromov2005.vaultchat.core.device

import java.security.MessageDigest
import java.security.SecureRandom

/** Canonical Ed25519 enrollment operations; behavioral stubs for the Red commit. */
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

    private const val ZERO_UUID = "00000000-0000-0000-0000-000000000000"
    private val UUID_PATTERN = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

    fun isCanonicalUuid(value: String): Boolean = value != ZERO_UUID && UUID_PATTERN.matches(value)

    fun requireCanonicalUuid(value: String, label: String = "UUID"): String {
        require(isCanonicalUuid(value)) { "invalid $label" }
        return value
    }

    fun requireCanonicalServer(server: String): String {
        require(server.isNotEmpty()) { "invalid server" }
        val bytes = server.encodeToByteArray()
        require(bytes.size <= MAX_SERVER_BYTES && bytes.decodeToString() == server) { "invalid server" }
        return server
    }

    fun canonicalEnrollmentStatement(
        userId: String,
        deviceId: String,
        challenge: ByteArray,
        publicKey: ByteArray,
        audience: String = ENROLLMENT_AUDIENCE,
    ): ByteArray = throw UnsupportedOperationException("Red: canonical enrollment statement")

    fun signMessage(message: ByteArray, seed: ByteArray): ByteArray =
        throw UnsupportedOperationException("Red: Ed25519 sign")

    fun verifyMessage(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        throw UnsupportedOperationException("Red: Ed25519 verify")

    fun signEnrollmentStatement(statement: ByteArray, seed: ByteArray): ByteArray =
        throw UnsupportedOperationException("Red: enrollment sign")

    fun verifyEnrollmentStatement(publicKey: ByteArray, statement: ByteArray, signature: ByteArray): Boolean =
        throw UnsupportedOperationException("Red: enrollment verify")

    fun signEnrollment(
        userId: String,
        deviceId: String,
        challenge: ByteArray,
        publicKey: ByteArray,
        seed: ByteArray,
    ): ByteArray = throw UnsupportedOperationException("Red: enrollment signature")

    fun derivePublicKey(seed: ByteArray): ByteArray = throw UnsupportedOperationException("Red: derive public key")

    fun generateSeed(random: SecureRandom = SecureRandom()): ByteArray =
        ByteArray(SEED_BYTES).also { random.nextBytes(it) }

    fun fingerprint(publicKey: ByteArray): String {
        require(publicKey.size == PUBLIC_KEY_BYTES) { "invalid public key" }
        return sha256Hex(publicKey)
    }

    internal fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return buildString(digest.size * 2) {
            for (byte in digest) {
                val value = byte.toInt() and 0xff
                append("0123456789abcdef"[value ushr 4])
                append("0123456789abcdef"[value and 0x0f])
            }
        }
    }
}
