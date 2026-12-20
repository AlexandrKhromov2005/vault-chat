package io.github.alexandrkhromov2005.vaultchat.core.device

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.MessageDigest

class DeviceIdentityCryptoTest {
    private val userId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val deviceId = "33333333-3333-4333-8333-333333333333"
    private val otherUserId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val otherDeviceId = "44444444-4444-4444-8444-444444444444"

    @Test
    fun canonicalStatementMatchesGoWebVector() {
        val statement = DeviceIdentityCrypto.canonicalEnrollmentStatement(
            userId = userId,
            deviceId = deviceId,
            challenge = ByteArray(32) { 0x11 },
            publicKey = ByteArray(32) { it.toByte() },
        )

        assertEquals(204, statement.size)
        assertEquals(
            "7661756c742d6465766963652d656e726f6c6c2d7631" +
                "0000000f7661756c742d636861742d61757468" +
                "0000002461616161616161612d616161612d346161612d386161612d616161616161616161616161" +
                "0000002433333333333333332d333333332d343333332d383333332d333333333333333333333333" +
                "0000000765643235353139" +
                "000000201111111111111111111111111111111111111111111111111111111111111111" +
                "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            statement.toHex(),
        )
    }

    @Test
    fun canonicalStatementValidatesExactLengthsAndBounds() {
        val challenge = ByteArray(32) { 0x11 }
        val publicKey = ByteArray(32) { it.toByte() }

        assertRejected {
            DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, deviceId, challenge, publicKey, audience = "")
        }
        assertRejected {
            DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, deviceId, challenge, publicKey, audience = "a".repeat(513))
        }
        assertRejected {
            DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, deviceId, challenge, publicKey, audience = "é".repeat(257))
        }
        assertRejected {
            DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, deviceId, challenge, publicKey, audience = "\uD800")
        }
        assertRejected { DeviceIdentityCrypto.canonicalEnrollmentStatement(userId.uppercase(), deviceId, challenge, publicKey) }
        assertRejected {
            DeviceIdentityCrypto.canonicalEnrollmentStatement(
                userId,
                deviceId.replace('3', 'a').uppercase(),
                challenge,
                publicKey,
            )
        }
        assertRejected { DeviceIdentityCrypto.canonicalEnrollmentStatement("00000000-0000-0000-0000-000000000000", deviceId, challenge, publicKey) }
        assertRejected { DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, "00000000-0000-0000-0000-000000000000", challenge, publicKey) }
        assertRejected { DeviceIdentityCrypto.canonicalEnrollmentStatement("not-a-user", deviceId, challenge, publicKey) }
        assertRejected { DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, "not-a-device", challenge, publicKey) }
        assertRejected { DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, deviceId, challenge.copyOf(31), publicKey) }
        assertRejected { DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, deviceId, challenge + 0, publicKey) }
        assertRejected { DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, deviceId, challenge, publicKey.copyOf(31)) }
        assertRejected { DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, deviceId, challenge, publicKey + 0) }

        val maxAscii = DeviceIdentityCrypto.canonicalEnrollmentStatement(
            userId, deviceId, challenge, publicKey, audience = "a".repeat(512),
        )
        assertEquals(701, maxAscii.size)
        val maxUtf8 = DeviceIdentityCrypto.canonicalEnrollmentStatement(
            userId, deviceId, challenge, publicKey, audience = "é".repeat(256),
        )
        assertEquals(701, maxUtf8.size)

        val seed = ByteArray(32) { 0x19 }
        val derivedPublic = DeviceIdentityCrypto.derivePublicKey(seed)
        assertRejected { DeviceIdentityCrypto.signEnrollmentStatement(ByteArray(0), seed) }
        assertRejected { DeviceIdentityCrypto.signEnrollmentStatement(ByteArray(2049) { 1 }, seed) }
        val signature = DeviceIdentityCrypto.signEnrollmentStatement(ByteArray(2048) { 1 }, seed)
        assertTrue(DeviceIdentityCrypto.verifyEnrollmentStatement(derivedPublic, ByteArray(2048) { 1 }, signature))
        assertFalse(DeviceIdentityCrypto.verifyEnrollmentStatement(derivedPublic, ByteArray(0), signature))
        assertFalse(DeviceIdentityCrypto.verifyEnrollmentStatement(derivedPublic, ByteArray(2049) { 1 }, signature))
    }

    @Test
    fun rfc8032EmptyMessageVector() {
        val seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".hexToBytes()
        val expectedPublic = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".hexToBytes()
        val expectedSignature =
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

        assertArrayEquals(expectedPublic, DeviceIdentityCrypto.derivePublicKey(seed))
        val signature = DeviceIdentityCrypto.signMessage(ByteArray(0), seed)
        assertArrayEquals(expectedSignature.hexToBytes(), signature)
        assertTrue(DeviceIdentityCrypto.verifyMessage(expectedPublic, ByteArray(0), signature))

        val tampered = signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFalse(DeviceIdentityCrypto.verifyMessage(expectedPublic, ByteArray(0), tampered))
        assertFalse(DeviceIdentityCrypto.verifyMessage(expectedPublic, byteArrayOf(1), signature))
        assertFalse(DeviceIdentityCrypto.verifyMessage(expectedPublic, ByteArray(0), signature.copyOf(63)))
        assertFalse(DeviceIdentityCrypto.verifyMessage(expectedPublic.copyOf(31), ByteArray(0), signature))
    }

    @Test
    fun enrollmentSignatureBindsEveryFieldAndUsesFixedAudience() {
        val seed = ByteArray(32) { 0x7a }
        val publicKey = DeviceIdentityCrypto.derivePublicKey(seed)
        val challenge = ByteArray(32) { 0x5c }
        val statement = DeviceIdentityCrypto.canonicalEnrollmentStatement(userId, deviceId, challenge, publicKey)

        val signature = DeviceIdentityCrypto.signEnrollmentStatement(statement, seed)
        assertEquals(64, signature.size)
        assertTrue(DeviceIdentityCrypto.verifyEnrollmentStatement(publicKey, statement, signature))
        assertArrayEquals(signature, DeviceIdentityCrypto.signEnrollmentStatement(statement, seed))

        val signedEnrollment = DeviceIdentityCrypto.signEnrollment(userId, deviceId, challenge, publicKey, seed)
        assertArrayEquals(signature, signedEnrollment)
        assertTrue(
            DeviceIdentityCrypto.verifyEnrollmentStatement(
                publicKey,
                DeviceIdentityCrypto.canonicalEnrollmentStatement(
                    userId,
                    deviceId,
                    challenge,
                    publicKey,
                    audience = DeviceIdentityCrypto.ENROLLMENT_AUDIENCE,
                ),
                signedEnrollment,
            ),
        )

        assertFalse(
            DeviceIdentityCrypto.verifyEnrollmentStatement(
                publicKey,
                DeviceIdentityCrypto.canonicalEnrollmentStatement(
                    otherUserId, deviceId, challenge, publicKey,
                ),
                signature,
            ),
        )
        assertFalse(
            DeviceIdentityCrypto.verifyEnrollmentStatement(
                publicKey,
                DeviceIdentityCrypto.canonicalEnrollmentStatement(
                    userId, otherDeviceId, challenge, publicKey,
                ),
                signature,
            ),
        )
        assertFalse(
            DeviceIdentityCrypto.verifyEnrollmentStatement(
                publicKey,
                DeviceIdentityCrypto.canonicalEnrollmentStatement(
                    userId, deviceId, challenge, publicKey, audience = "other-audience",
                ),
                signature,
            ),
        )
        assertFalse(
            DeviceIdentityCrypto.verifyEnrollmentStatement(
                publicKey,
                DeviceIdentityCrypto.canonicalEnrollmentStatement(
                    userId, deviceId, ByteArray(32) { 0x11 }, publicKey,
                ),
                signature,
            ),
        )
        assertFalse(
            DeviceIdentityCrypto.verifyEnrollmentStatement(
                publicKey,
                DeviceIdentityCrypto.canonicalEnrollmentStatement(
                    userId, deviceId, challenge, DeviceIdentityCrypto.derivePublicKey(ByteArray(32) { 0x19 }),
                ),
                signature,
            ),
        )
        assertFalse(DeviceIdentityCrypto.verifyEnrollmentStatement(publicKey, statement, signature.copyOf(63)))
        assertFalse(DeviceIdentityCrypto.verifyEnrollmentStatement(publicKey.copyOf(31), statement, signature))

        val wrongKey = DeviceIdentityCrypto.derivePublicKey(ByteArray(32) { 0x19 })
        assertRejected { DeviceIdentityCrypto.signEnrollment(userId, deviceId, challenge, wrongKey, seed) }
    }

    @Test
    fun fingerprintIsLowercaseSha256OfPublicKey() {
        val publicKey = ByteArray(32) { it.toByte() }
        val expected = MessageDigest.getInstance("SHA-256").digest(publicKey).toHex()
        assertEquals(expected, DeviceIdentityCrypto.fingerprint(publicKey))
        assertEquals(64, expected.length)
        assertTrue(expected.matches(Regex("^[0-9a-f]{64}$")))
        assertRejected { DeviceIdentityCrypto.fingerprint(publicKey.copyOf(31)) }
        assertRejected { DeviceIdentityCrypto.fingerprint(publicKey + 0) }
    }

    @Test
    fun uuidValidationIsStrictLowercaseNonZero() {
        assertTrue(DeviceIdentityCrypto.isCanonicalUuid(userId))
        assertTrue(DeviceIdentityCrypto.isCanonicalUuid(deviceId))
        assertFalse(DeviceIdentityCrypto.isCanonicalUuid(""))
        assertFalse(DeviceIdentityCrypto.isCanonicalUuid("not-a-uuid"))
        assertFalse(DeviceIdentityCrypto.isCanonicalUuid(userId.uppercase()))
        assertFalse(DeviceIdentityCrypto.isCanonicalUuid("00000000-0000-0000-0000-000000000000"))
        assertFalse(DeviceIdentityCrypto.isCanonicalUuid(userId + "0"))
        assertRejected { DeviceIdentityCrypto.requireCanonicalUuid(userId.uppercase(), "user ID") }
        assertRejected { DeviceIdentityCrypto.requireCanonicalServer("") }
        assertRejected { DeviceIdentityCrypto.requireCanonicalServer("a".repeat(513)) }
        assertRejected { DeviceIdentityCrypto.requireCanonicalServer("\uD800") }
    }

    private fun assertRejected(block: () -> Unit) {
        try {
            block()
        } catch (_: IllegalArgumentException) {
            return
        }
        fail("expected IllegalArgumentException")
    }
}

internal fun ByteArray.toHex(): String = buildString(size * 2) {
    for (byte in this@toHex) {
        val value = byte.toInt() and 0xff
        append(HEX[value ushr 4])
        append(HEX[value and 0x0f])
    }
}

internal fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0)
    return ByteArray(length / 2) { index ->
        val high = HEX.indexOf(this[index * 2])
        val low = HEX.indexOf(this[index * 2 + 1])
        require(high >= 0 && low >= 0)
        ((high shl 4) or low).toByte()
    }
}

private const val HEX = "0123456789abcdef"
