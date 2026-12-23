package vault.e2ee

import java.io.File
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.NamedParameterSpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import uniffi.vault_e2ee.KeyPackageSigner
import uniffi.vault_e2ee.PairSessionException
import uniffi.vault_e2ee.PairSessionSigner
import uniffi.vault_e2ee.createPairSession
import uniffi.vault_e2ee.issueSealedKeyPackage
import uniffi.vault_e2ee.joinPairSession

/**
 * Host binding contract for the native-only opaque TrustedPairSession wrapper.
 *
 * Both devices use disposable synthetic Ed25519 seeds from the existing
 * device-identity fixture. The test issues a sealed Bob KeyPackage through the
 * real callback path, creates and joins a native pair, exchanges encrypted
 * messages both ways, and rejects wrong group, wrapping key, reference, trust,
 * AAD and replay. Nothing here activates production or network behavior.
 *
 * The sealed record is not journaled by this in-memory wrapper; the caller MUST
 * atomically consume a package before invoking join in durable use.
 */
class PairSessionTest {
    private val vectorText: String = File(
        File(System.getProperty("vault.e2ee.vectors")).parentFile,
        "device-identity.json",
    ).readText(Charsets.UTF_8)

    private fun vectorField(name: String): String =
        Regex("\"$name\"\\s*:\\s*\"([^\"]+)\"").find(vectorText)?.groupValues?.get(1)
            ?: error("missing $name in device identity vector")

    private val aliceUserId = vectorField("user_id").dropLast(1) + "a"
    private val bobUserId = vectorField("user_id").dropLast(1) + "b"
    private val aliceDeviceId = vectorField("old_device_id")
    private val bobDeviceId = vectorField("new_device_id")
    private val aliceSeed = vectorField("old_signing_key")
    private val bobSeed = vectorField("new_signing_key")
    private val alicePublicKey = vectorField("old_public_key")
    private val bobPublicKey = vectorField("new_public_key")
    private val groupId = "00000000-0000-4000-8000-0000000000aa"
    private val wrongGroupId = "00000000-0000-4000-8000-0000000000bb"
    private val scope = ByteArray(32) { 0x71 }
    private val wrappingKey = ByteArray(32) { 0x61 }
    private val wrongWrappingKey = ByteArray(32) { 0x62 }
    private val aad = "pair/aad".toByteArray(Charsets.UTF_8)
    private val wrongAad = "wrong/aad".toByteArray(Charsets.UTF_8)

    private fun trustState(
        userId: String,
        deviceId: String,
        publicKey: String,
        version: Long = 7,
        revoked: Boolean = false,
    ): String =
        """{"user_id":"$userId","version":$version,"entries":[{"device_id":"$deviceId","public_key":"$publicKey","revoked":$revoked}],"challenge_tombstones":[]}"""

    private class KeySigner(
        private val delegate: (ByteArray) -> ByteArray?,
    ) : KeyPackageSigner {
        var calls: Int = 0
            private set

        override fun sign(payload: ByteArray): ByteArray? {
            calls++
            return delegate(payload)
        }
    }

    private class PairSigner(
        private val delegate: (ByteArray) -> ByteArray?,
    ) : PairSessionSigner {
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

    private fun pairSigner(seedHex: String): PairSigner {
        val key = privateKey(seedHex)
        return PairSigner { payload -> sign(key, payload) }
    }

    private fun keySigner(seedHex: String): KeySigner {
        val key = privateKey(seedHex)
        return KeySigner { payload -> sign(key, payload) }
    }

    private fun String.hexToBytes(): ByteArray {
        require(length % 2 == 0)
        return ByteArray(length / 2) { index ->
            substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }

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

    private fun issueForBob(bobState: String) =
        issueSealedKeyPackage(
            bobState,
            bobUserId,
            bobDeviceId,
            scope,
            wrappingKey,
            keySigner(bobSeed),
        )

    private fun assertRejectedJoin(
        bobState: String,
        aliceState: String,
        expectedGroupId: String,
        wrappingKeyToUse: ByteArray,
        alterReference: Boolean,
    ) {
        // Each negative join gets its own freshly issued sealed record and
        // owner group, so the test obeys the caller's atomic consume rule.
        val issued = issueForBob(bobState)
        val created = createPairSession(
            aliceState,
            aliceUserId,
            aliceDeviceId,
            bobState,
            bobUserId,
            bobDeviceId,
            groupId,
            issued.wire,
            pairSigner(aliceSeed),
        )
        val ownerSession = created.session
        try {
            val referenceToUse = if (alterReference) {
                issued.reference.dropLast(1) +
                    (if (issued.reference.last() == '0') '1' else '0')
            } else {
                issued.reference
            }
            assertFailsWith<PairSessionException> {
                joinPairSession(
                    bobState,
                    bobUserId,
                    bobDeviceId,
                    aliceState,
                    aliceUserId,
                    aliceDeviceId,
                    expectedGroupId,
                    issued.sealed,
                    wrappingKeyToUse,
                    scope,
                    referenceToUse,
                    created.welcome,
                    created.ratchetTree,
                )
            }
        } finally {
            ownerSession.destroy()
        }
    }

    @Test
    fun twoWayEncryptedPairRejectsWrongGroupKeyTrustAadAndReplay() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)

        val bobKeySigner = keySigner(bobSeed)
        val issued = issueSealedKeyPackage(
            bobState,
            bobUserId,
            bobDeviceId,
            scope,
            wrappingKey,
            bobKeySigner,
        )
        assertTrue(bobKeySigner.calls > 0)
        assertTrue(issued.wire.isNotEmpty() && issued.wire.size <= 16 * 1024)
        assertTrue(issued.reference.matches(Regex("[0-9a-f]{64}")))
        assertTrue(issued.sealed.isNotEmpty())

        val invalidCreateSigner = pairSigner(aliceSeed)
        assertFailsWith<PairSessionException> {
            createPairSession(
                aliceState,
                aliceUserId,
                aliceDeviceId,
                bobState,
                bobUserId,
                bobDeviceId,
                groupId.uppercase(),
                issued.wire,
                invalidCreateSigner,
            )
        }
        assertEquals(0, invalidCreateSigner.calls)

        val revokedPeerState = trustState(
            bobUserId,
            bobDeviceId,
            bobPublicKey,
            revoked = true,
        )
        val wrongTrustCreateSigner = pairSigner(aliceSeed)
        assertFailsWith<PairSessionException> {
            createPairSession(
                aliceState,
                aliceUserId,
                aliceDeviceId,
                revokedPeerState,
                bobUserId,
                bobDeviceId,
                groupId,
                issued.wire,
                wrongTrustCreateSigner,
            )
        }
        assertEquals(0, wrongTrustCreateSigner.calls)

        val createSigner = pairSigner(aliceSeed)
        val created = createPairSession(
            aliceState,
            aliceUserId,
            aliceDeviceId,
            bobState,
            bobUserId,
            bobDeviceId,
            groupId,
            issued.wire,
            createSigner,
        )
        assertTrue(createSigner.calls > 0)
        assertTrue(created.commit.isNotEmpty())
        assertTrue(created.welcome.isNotEmpty())
        assertTrue(created.ratchetTree.isNotEmpty())

        val aliceSession = created.session
        val bobSession = joinPairSession(
            bobState,
            bobUserId,
            bobDeviceId,
            aliceState,
            aliceUserId,
            aliceDeviceId,
            groupId,
            issued.sealed,
            wrappingKey,
            scope,
            issued.reference,
            created.welcome,
            created.ratchetTree,
        )
        try {
            assertRejectedJoin(
                bobState,
                aliceState,
                wrongGroupId,
                wrappingKey,
                alterReference = false,
            )
            assertRejectedJoin(
                bobState,
                aliceState,
                groupId,
                wrongWrappingKey,
                alterReference = false,
            )
            assertRejectedJoin(
                bobState,
                aliceState,
                groupId,
                wrappingKey,
                alterReference = true,
            )

            val plaintext = "hello bob from alice".toByteArray(Charsets.UTF_8)
            val aliceKey = privateKey(aliceSeed)
            val aliceSender = PairSigner { payload ->
                // A native callback may accidentally re-enter the same handle.
                // Reject immediately rather than deadlocking on the held lock.
                assertFailsWith<PairSessionException> {
                    aliceSession.decrypt(aliceState, bobState, aad, byteArrayOf(1))
                }
                sign(aliceKey, payload)
            }
            val first = aliceSession.send(
                aliceState,
                bobState,
                aad,
                plaintext,
                aliceSender,
            )
            assertTrue(aliceSender.calls > 0)
            assertFalse(first.containsSubsequence(plaintext))
            assertFalse(first.containsSubsequence(aliceSeed.hexToBytes()))

            val wrongBobTrust = trustState(
                bobUserId,
                bobDeviceId,
                bobPublicKey,
                version = 8,
            )
            assertFailsWith<PairSessionException> {
                bobSession.decrypt(wrongBobTrust, aliceState, aad, first)
            }
            assertFailsWith<PairSessionException> {
                bobSession.decrypt(bobState, aliceState, wrongAad, first)
            }
            assertContentEquals(
                plaintext,
                bobSession.decrypt(bobState, aliceState, aad, first),
            )
            assertFailsWith<PairSessionException> {
                bobSession.decrypt(bobState, aliceState, aad, first)
            }

            val wrongAliceTrust = trustState(
                aliceUserId,
                aliceDeviceId,
                alicePublicKey,
                version = 8,
            )
            val wrongTrustSendSigner = pairSigner(aliceSeed)
            assertFailsWith<PairSessionException> {
                aliceSession.send(
                    wrongAliceTrust,
                    bobState,
                    aad,
                    "must not be signed".toByteArray(Charsets.UTF_8),
                    wrongTrustSendSigner,
                )
            }
            assertEquals(0, wrongTrustSendSigner.calls)

            val replyPlaintext = "hello alice from bob".toByteArray(Charsets.UTF_8)
            val bobSender = pairSigner(bobSeed)
            val reply = bobSession.send(
                bobState,
                aliceState,
                aad,
                replyPlaintext,
                bobSender,
            )
            assertTrue(bobSender.calls > 0)
            assertFalse(reply.containsSubsequence(replyPlaintext))
            assertContentEquals(
                replyPlaintext,
                aliceSession.decrypt(aliceState, bobState, aad, reply),
            )
        } finally {
            aliceSession.destroy()
            bobSession.destroy()
        }
    }
}
