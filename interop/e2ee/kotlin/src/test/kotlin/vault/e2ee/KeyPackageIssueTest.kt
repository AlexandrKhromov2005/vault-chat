package vault.e2ee

import java.io.File
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.NamedParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import uniffi.vault_e2ee.KeyPackageIssueException
import uniffi.vault_e2ee.KeyPackageSigner
import uniffi.vault_e2ee.issueSealedKeyPackage
import uniffi.vault_e2ee.keyPackageMetadata

/**
 * Host binding contract for the native-only UniFFI KeyPackage issue path.
 *
 * The callback runs synchronously in Kotlin and signs only the native MLS
 * payload with a disposable synthetic Ed25519 key from the existing trust
 * vector. Rejected inputs must never reach the callback, and the returned
 * record must be matchable against the public metadata path.
 */
class KeyPackageIssueTest {
    private val vectorText: String = File(
        File(System.getProperty("vault.e2ee.vectors")).parentFile,
        "device-identity.json",
    ).readText(Charsets.UTF_8)

    private fun vectorField(name: String): String =
        Regex("\"$name\"\\s*:\\s*\"([^\"]+)\"").find(vectorText)?.groupValues?.get(1)
            ?: error("missing $name in device identity vector")

    // The vector UUIDs contain only digits; use synthetic hexadecimal IDs
    // so the uppercase rejection cases are genuinely noncanonical.
    private val userId = vectorField("user_id").dropLast(1) + "a"
    private val oldDeviceId = vectorField("old_device_id").dropLast(1) + "b"
    private val newDeviceId = vectorField("new_device_id")
    private val oldSeed = vectorField("old_signing_key")
    private val newSeed = vectorField("new_signing_key")
    private val oldPublicKey = vectorField("old_public_key")
    private val newPublicKey = vectorField("new_public_key")

    private val trustState =
        """{"user_id":"$userId","version":7,"entries":[{"device_id":"$oldDeviceId","public_key":"$oldPublicKey","revoked":false}],"challenge_tombstones":[]}"""
    private val revokedState =
        """{"user_id":"$userId","version":7,"entries":[{"device_id":"$oldDeviceId","public_key":"$oldPublicKey","revoked":true}],"challenge_tombstones":[]}"""
    private val unknownDeviceState =
        """{"user_id":"$userId","version":7,"entries":[{"device_id":"$newDeviceId","public_key":"$newPublicKey","revoked":false}],"challenge_tombstones":[]}"""
    private val wrongUserState =
        """{"user_id":"00000000-0000-4000-8000-0000000000ff","version":7,"entries":[{"device_id":"$oldDeviceId","public_key":"$oldPublicKey","revoked":false}],"challenge_tombstones":[]}"""

    private val scope = ByteArray(32) { 0x71 }
    private val wrappingKey = ByteArray(32) { 0x61 }

    private class TestCallback(
        private val delegate: (ByteArray) -> ByteArray?,
    ) : KeyPackageSigner {
        var calls: Int = 0
            private set

        override fun sign(payload: ByteArray): ByteArray? {
            calls++
            return delegate(payload)
        }
    }

    private fun privateKey(seedHex: String): PrivateKey =
        KeyFactory.getInstance("Ed25519").generatePrivate(
            EdECPrivateKeySpec(NamedParameterSpec.ED25519, seedHex.hexToBytes()),
        )

    private fun sign(key: PrivateKey, payload: ByteArray): ByteArray {
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(key)
        signer.update(payload)
        return signer.sign()
    }

    private fun signingCallback(seedHex: String): TestCallback {
        val key = privateKey(seedHex)
        return TestCallback { payload -> sign(key, payload) }
    }

    private fun assertRejectedWithoutSigner(
        state: String = trustState,
        user: String = userId,
        device: String = oldDeviceId,
        candidateScope: ByteArray = scope,
        candidateKey: ByteArray = wrappingKey,
    ) {
        val signer = signingCallback(oldSeed)
        assertFailsWith<KeyPackageIssueException> {
            issueSealedKeyPackage(state, user, device, candidateScope, candidateKey, signer)
        }
        assertEquals(0, signer.calls)
    }

    @Test
    fun realCallbackIssuesSealedRecordAndMatchesMetadata() {
        val signer = signingCallback(oldSeed)
        val record = issueSealedKeyPackage(
            trustState,
            userId,
            oldDeviceId,
            scope,
            wrappingKey,
            signer,
        )

        assertTrue(signer.calls > 0)
        assertTrue(record.wire.isNotEmpty() && record.wire.size <= 16 * 1024)
        assertTrue(record.reference.matches(Regex("[0-9a-f]{64}")))
        assertEquals("7", record.trustVersion)
        assertTrue(record.sealed.size in 30..(64 * 1024))
        assertEquals(1, record.sealed[0].toInt())
        val seed = oldSeed.hexToBytes()
        assertFalse(record.wire.containsSubsequence(seed))
        assertFalse(record.sealed.containsSubsequence(seed))

        val now = (System.currentTimeMillis() / 1000).toULong()
        val metadata = keyPackageMetadata(
            trustState,
            userId,
            oldDeviceId,
            record.wire.toHex(),
            now,
        )
        assertTrue(metadata.contains("\"ref\":\"${record.reference}\""))
        assertTrue(metadata.contains("\"user_id\":\"$userId\""))
        assertTrue(metadata.contains("\"device_id\":\"$oldDeviceId\""))
        assertTrue(metadata.contains("\"trust_version\":\"7\""))
        assertTrue(metadata.contains("\"ciphersuite\":1"))
        assertTrue(metadata.contains("\"last_resort\":false"))

        val second = issueSealedKeyPackage(
            trustState,
            userId,
            oldDeviceId,
            scope,
            wrappingKey,
            signingCallback(oldSeed),
        )
        assertNotEquals(record.reference, second.reference)
        assertFalse(record.wire.contentEquals(second.wire))
        assertFalse(record.sealed.contentEquals(second.sealed))
    }

    @Test
    fun rejectsWrongSignerMalformedSignatureAndRefusal() {
        val oldKey = privateKey(oldSeed)
        val cases = listOf(
            signingCallback(newSeed),
            TestCallback { payload -> sign(oldKey, payload).copyOf(63) },
            TestCallback { ByteArray(64) },
            TestCallback { null },
        )
        for (signer in cases) {
            val error = assertFailsWith<KeyPackageIssueException> {
                issueSealedKeyPackage(
                    trustState,
                    userId,
                    oldDeviceId,
                    scope,
                    wrappingKey,
                    signer,
                )
            }
            assertTrue(signer.calls > 0)
            assertFalse(error.toString().contains(oldSeed))
            assertFalse(error.toString().contains(newSeed))
        }
    }

    @Test
    fun rejectsInvalidInputsWithoutCallingSigner() {
        val oversizedState = " ".repeat(256 * 1024 + 1)
        for (state in listOf(
            "",
            "not json",
            "{}",
            oversizedState,
            revokedState,
            unknownDeviceState,
            wrongUserState,
        )) {
            assertRejectedWithoutSigner(state = state)
        }

        val nilUuid = "00000000-0000-0000-0000-000000000000"
        val otherUserId = "00000000-0000-4000-8000-0000000000ff"
        for (user in listOf(
            userId.uppercase(),
            userId.replace("-", ""),
            nilUuid,
            otherUserId,
        )) {
            assertRejectedWithoutSigner(user = user)
        }
        for (device in listOf(
            oldDeviceId.uppercase(),
            oldDeviceId.replace("-", ""),
            nilUuid,
            newDeviceId,
        )) {
            assertRejectedWithoutSigner(device = device)
        }
        for (invalidScope in listOf(
            ByteArray(0),
            ByteArray(31) { 0x71 },
            ByteArray(33) { 0x71 },
            ByteArray(32),
        )) {
            assertRejectedWithoutSigner(candidateScope = invalidScope)
        }
        for (invalidKey in listOf(
            ByteArray(0),
            ByteArray(31) { 0x61 },
            ByteArray(33) { 0x61 },
        )) {
            assertRejectedWithoutSigner(candidateKey = invalidKey)
        }
    }

    private fun String.hexToBytes(): ByteArray {
        require(length % 2 == 0)
        return ByteArray(length / 2) { index ->
            substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it) }

    private fun ByteArray.containsSubsequence(needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > size) return false
        outer@ for (start in 0..size - needle.size) {
            for (offset in needle.indices) {
                if (this[start + offset] != needle[offset]) continue@outer
            }
            return true
        }
        return false
    }
}
