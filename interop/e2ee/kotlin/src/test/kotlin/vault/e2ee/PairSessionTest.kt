package vault.e2ee

import java.io.File
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.NamedParameterSpec
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import uniffi.vault_e2ee.KeyPackageSigner
import uniffi.vault_e2ee.PairSession
import uniffi.vault_e2ee.PairSessionException
import uniffi.vault_e2ee.PairSessionSigner
import uniffi.vault_e2ee.authenticateRoomBoundPairJournalJoin
import uniffi.vault_e2ee.createPairSession
import uniffi.vault_e2ee.createRoomBoundPairSession
import uniffi.vault_e2ee.issueSealedKeyPackage
import uniffi.vault_e2ee.joinPairSession
import uniffi.vault_e2ee.joinRoomBoundPairSession
import uniffi.vault_e2ee.prepareRoomBoundPairJournalJoin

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
    private val roomId = "00000000-0000-4000-8000-0000000000cc"
    private val wrongRoomId = "00000000-0000-4000-8000-0000000000dd"
    private val nilId = "00000000-0000-0000-0000-000000000000"
    private val aliceClientMessageId = "00000000-0000-4000-8000-0000000000e1"
    private val bobClientMessageId = "00000000-0000-4000-8000-0000000000e2"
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

    private fun uuidBytes(value: String): ByteArray {
        val uuid = UUID.fromString(value)
        return ByteBuffer.allocate(16)
            .putLong(uuid.mostSignificantBits)
            .putLong(uuid.leastSignificantBits)
            .array()
    }

    private fun canonicalAad(
        roomId: String,
        groupId: String,
        epoch: Long,
        senderDeviceId: String,
        clientMessageId: String,
    ): ByteArray =
        ByteBuffer.allocate(74)
            .put(1.toByte())
            .put(uuidBytes(roomId))
            .put(uuidBytes(groupId))
            .putLong(epoch)
            .put(uuidBytes(senderDeviceId))
            .put(uuidBytes(clientMessageId))
            .put(1.toByte())
            .array()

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

    private fun assertRejectedBoundJoin(
        bobState: String,
        aliceState: String,
        expectedGroupId: String,
        expectedRoomId: String,
        wrappingKeyToUse: ByteArray,
        alterReference: Boolean,
    ) {
        // Each negative join gets its own freshly issued sealed record and
        // bound owner group, so the test obeys the caller's atomic consume rule.
        val issued = issueForBob(bobState)
        val created = createRoomBoundPairSession(
            aliceState,
            aliceUserId,
            aliceDeviceId,
            bobState,
            bobUserId,
            bobDeviceId,
            groupId,
            roomId,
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
                joinRoomBoundPairSession(
                    bobState,
                    bobUserId,
                    bobDeviceId,
                    aliceState,
                    aliceUserId,
                    aliceDeviceId,
                    expectedGroupId,
                    expectedRoomId,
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

    private fun connectBoundPair(
        aliceState: String,
        bobState: String,
    ): Pair<PairSession, PairSession> {
        val issued = issueForBob(bobState)
        val created = createRoomBoundPairSession(
            aliceState,
            aliceUserId,
            aliceDeviceId,
            bobState,
            bobUserId,
            bobDeviceId,
            groupId,
            roomId,
            issued.wire,
            pairSigner(aliceSeed),
        )
        val aliceSession = created.session
        return try {
            val bobSession = joinRoomBoundPairSession(
                bobState,
                bobUserId,
                bobDeviceId,
                aliceState,
                aliceUserId,
                aliceDeviceId,
                groupId,
                roomId,
                issued.sealed,
                wrappingKey,
                scope,
                issued.reference,
                created.welcome,
                created.ratchetTree,
            )
            Pair(aliceSession, bobSession)
        } catch (error: Throwable) {
            aliceSession.destroy()
            throw error
        }
    }

    @Test
    fun freshWelcomeJournalBindingReturnsOpaqueCandidateAndRejectsSharedDomains() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)
        val pairKey = ByteArray(32) { 0x72 }
        val pairScope = ByteArray(32) { 0x73 }
        // Each attempt has a synthetic newly issued package. No attempt
        // retries consumption or exposes a live joiner handle.
        for (case in 0..7) {
            val issued = issueForBob(bobState)
            val created = createRoomBoundPairSession(
                aliceState, aliceUserId, aliceDeviceId,
                bobState, bobUserId, bobDeviceId,
                groupId, roomId, issued.wire, pairSigner(aliceSeed),
            )
            try {
                val prepare = {
                    prepareRoomBoundPairJournalJoin(
                        bobState, bobUserId, bobDeviceId,
                        aliceState, aliceUserId, aliceDeviceId,
                        groupId, if (case == 4) wrongRoomId else roomId,
                        issued.sealed, if (case == 5) ByteArray(31) else wrappingKey,
                        scope, issued.reference,
                        created.welcome, created.ratchetTree,
                        when (case) {
                            1 -> wrappingKey
                            6 -> ByteArray(31)
                            7 -> ByteArray(32)
                            else -> pairKey
                        },
                        when (case) {
                            2 -> scope
                            3 -> ByteArray(32)
                            else -> pairScope
                        },
                    )
                }
                if (case == 0) {
                    val candidate = prepare()
                    assertEquals(issued.reference, candidate.consumedReference)
                    assertEquals(1uL, candidate.generation)
                    assertEquals(created.session.roomBoundContext(aliceState, bobState).epoch, candidate.epoch)
                    assertTrue(candidate.sealed.size in 34..(1024 * 1024))
                    assertEquals(1.toByte(), candidate.sealed[0])
                    val expectedAck = MessageDigest.getInstance("SHA-256").digest(
                        "vault-chat/e2ee/pair-join-ack-id/v1".toByteArray(Charsets.UTF_8) + byteArrayOf(0) +
                            pairScope + ByteBuffer.allocate(8).putLong(candidate.epoch.toLong()).array() +
                            MessageDigest.getInstance("SHA-256").digest(candidate.sealed),
                    ).joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    val authenticate = { record: ByteArray, key: ByteArray, storageScope: ByteArray, epoch: ULong, trust: String, room: String ->
                        authenticateRoomBoundPairJournalJoin(
                            bobState, bobUserId, bobDeviceId,
                            trust, aliceUserId, aliceDeviceId, groupId, room,
                            record, key, storageScope, epoch,
                        )
                    }
                    repeat(2) {
                        assertEquals(expectedAck, authenticate(candidate.sealed, pairKey, pairScope, candidate.epoch, aliceState, roomId))
                    }
                    val corrupted = candidate.sealed.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
                    assertFailsWith<PairSessionException> { authenticate(corrupted, pairKey, pairScope, candidate.epoch, aliceState, roomId) }
                    assertFailsWith<PairSessionException> { authenticate(candidate.sealed, wrappingKey, pairScope, candidate.epoch, aliceState, roomId) }
                    assertFailsWith<PairSessionException> { authenticate(candidate.sealed, pairKey, scope, candidate.epoch, aliceState, roomId) }
                    assertFailsWith<PairSessionException> { authenticate(candidate.sealed, pairKey, pairScope, candidate.epoch + 1uL, aliceState, roomId) }
                    assertFailsWith<PairSessionException> { authenticate(candidate.sealed, pairKey, pairScope, candidate.epoch, trustState(aliceUserId, aliceDeviceId, alicePublicKey, 8), roomId) }
                    assertFailsWith<PairSessionException> { authenticate(candidate.sealed, pairKey, pairScope, candidate.epoch, aliceState, wrongRoomId) }
                } else {
                    assertFailsWith<PairSessionException> { prepare() }
                }
            } finally {
                created.session.destroy()
            }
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

    @Test
    fun roomBoundPairExposesPublicContextAndCarriesCanonicalTwoWayMessages() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)
        val (aliceSession, bobSession) = connectBoundPair(aliceState, bobState)
        try {
            val aliceContext = aliceSession.roomBoundContext(aliceState, bobState)
            val bobContext = bobSession.roomBoundContext(bobState, aliceState)
            assertEquals(roomId, aliceContext.roomId)
            assertEquals(groupId, aliceContext.groupId)
            assertEquals(aliceDeviceId, aliceContext.selfDeviceId)
            assertEquals(roomId, bobContext.roomId)
            assertEquals(groupId, bobContext.groupId)
            assertEquals(bobDeviceId, bobContext.selfDeviceId)
            assertEquals(aliceContext.epoch, bobContext.epoch)
            assertTrue(aliceContext.epoch > 0UL)

            val epoch = aliceContext.epoch.toLong()
            val aliceAad = canonicalAad(
                roomId,
                groupId,
                epoch,
                aliceDeviceId,
                aliceClientMessageId,
            )
            assertEquals(74, aliceAad.size)

            val invalidAads = listOf(
                canonicalAad(wrongRoomId, groupId, epoch, aliceDeviceId, aliceClientMessageId),
                canonicalAad(roomId, wrongGroupId, epoch, aliceDeviceId, aliceClientMessageId),
                canonicalAad(groupId, roomId, epoch, aliceDeviceId, aliceClientMessageId),
                canonicalAad(roomId, groupId, epoch + 1, aliceDeviceId, aliceClientMessageId),
                canonicalAad(roomId, groupId, epoch, bobDeviceId, aliceClientMessageId),
                canonicalAad(roomId, groupId, epoch, aliceDeviceId, nilId),
                canonicalAad(nilId, groupId, epoch, aliceDeviceId, aliceClientMessageId),
                canonicalAad(roomId, nilId, epoch, aliceDeviceId, aliceClientMessageId),
                ByteArray(0),
                "short".toByteArray(Charsets.UTF_8),
                aliceAad + byteArrayOf(0),
                aliceAad.copyOf(aliceAad.size - 1),
                aliceAad.copyOf().also { it[0] = 2 },
                aliceAad.copyOf().also { it[73] = 2 },
            )
            for (invalidAad in invalidAads) {
                val signer = pairSigner(aliceSeed)
                assertFailsWith<PairSessionException> {
                    aliceSession.send(
                        aliceState,
                        bobState,
                        invalidAad,
                        "rejected".toByteArray(Charsets.UTF_8),
                        signer,
                    )
                }
                assertEquals(0, signer.calls)
            }

            val plaintext = "hello bound bob from alice".toByteArray(Charsets.UTF_8)
            val aliceSender = pairSigner(aliceSeed)
            val first = aliceSession.send(
                aliceState,
                bobState,
                aliceAad,
                plaintext,
                aliceSender,
            )
            assertTrue(aliceSender.calls > 0)
            assertFalse(first.containsSubsequence(plaintext))
            assertFalse(first.containsSubsequence(aliceSeed.hexToBytes()))

            val wrongRoomAad = canonicalAad(
                wrongRoomId,
                groupId,
                epoch,
                aliceDeviceId,
                aliceClientMessageId,
            )
            val wrongGroupAad = canonicalAad(
                roomId,
                wrongGroupId,
                epoch,
                aliceDeviceId,
                aliceClientMessageId,
            )
            assertFailsWith<PairSessionException> {
                bobSession.decrypt(bobState, aliceState, wrongRoomAad, first)
            }
            assertFailsWith<PairSessionException> {
                bobSession.decrypt(bobState, aliceState, wrongGroupAad, first)
            }
            assertContentEquals(
                plaintext,
                bobSession.decrypt(bobState, aliceState, aliceAad, first),
            )
            assertFailsWith<PairSessionException> {
                bobSession.decrypt(bobState, aliceState, aliceAad, first)
            }

            val bobAad = canonicalAad(
                roomId,
                groupId,
                bobContext.epoch.toLong(),
                bobDeviceId,
                bobClientMessageId,
            )
            assertEquals(74, bobAad.size)
            val replyPlaintext = "hello bound alice from bob".toByteArray(Charsets.UTF_8)
            val bobSender = pairSigner(bobSeed)
            val reply = bobSession.send(
                bobState,
                aliceState,
                bobAad,
                replyPlaintext,
                bobSender,
            )
            assertTrue(bobSender.calls > 0)
            assertFalse(reply.containsSubsequence(replyPlaintext))
            assertFalse(reply.containsSubsequence(bobSeed.hexToBytes()))
            assertContentEquals(
                replyPlaintext,
                aliceSession.decrypt(aliceState, bobState, bobAad, reply),
            )
        } finally {
            aliceSession.destroy()
            bobSession.destroy()
        }
    }

    @Test
    fun roomBoundContextAndMessagesRejectTrustChanges() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)
        val (aliceSession, bobSession) = connectBoundPair(aliceState, bobState)
        try {
            val context = aliceSession.roomBoundContext(aliceState, bobState)
            val wrongAliceTrust = trustState(
                aliceUserId,
                aliceDeviceId,
                alicePublicKey,
                version = 8,
            )
            val wrongBobTrust = trustState(
                bobUserId,
                bobDeviceId,
                bobPublicKey,
                version = 8,
            )
            val revokedBobTrust = trustState(
                bobUserId,
                bobDeviceId,
                bobPublicKey,
                revoked = true,
            )

            assertFailsWith<PairSessionException> {
                aliceSession.roomBoundContext(wrongAliceTrust, bobState)
            }
            assertFailsWith<PairSessionException> {
                aliceSession.roomBoundContext(aliceState, wrongBobTrust)
            }
            assertFailsWith<PairSessionException> {
                aliceSession.roomBoundContext(aliceState, revokedBobTrust)
            }
            assertFailsWith<PairSessionException> {
                bobSession.roomBoundContext(wrongBobTrust, aliceState)
            }
            val unchanged = aliceSession.roomBoundContext(aliceState, bobState)
            assertEquals(context.roomId, unchanged.roomId)
            assertEquals(context.groupId, unchanged.groupId)
            assertEquals(context.epoch, unchanged.epoch)
            assertEquals(context.selfDeviceId, unchanged.selfDeviceId)

            val aad = canonicalAad(
                roomId,
                groupId,
                context.epoch.toLong(),
                aliceDeviceId,
                aliceClientMessageId,
            )
            val wrongTrustSigner = pairSigner(aliceSeed)
            assertFailsWith<PairSessionException> {
                aliceSession.send(
                    wrongAliceTrust,
                    bobState,
                    aad,
                    "must not be signed".toByteArray(Charsets.UTF_8),
                    wrongTrustSigner,
                )
            }
            assertEquals(0, wrongTrustSigner.calls)

            val plaintext = "trusted bound message".toByteArray(Charsets.UTF_8)
            val message = aliceSession.send(
                aliceState,
                bobState,
                aad,
                plaintext,
                pairSigner(aliceSeed),
            )
            assertFailsWith<PairSessionException> {
                bobSession.decrypt(wrongBobTrust, aliceState, aad, message)
            }
            assertFailsWith<PairSessionException> {
                bobSession.decrypt(bobState, wrongAliceTrust, aad, message)
            }
            assertContentEquals(
                plaintext,
                bobSession.decrypt(bobState, aliceState, aad, message),
            )
        } finally {
            aliceSession.destroy()
            bobSession.destroy()
        }
    }

    @Test
    fun legacyRoomBoundContextGetterRejects() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)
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
            assertFailsWith<PairSessionException> {
                aliceSession.roomBoundContext(aliceState, bobState)
            }
            assertFailsWith<PairSessionException> {
                bobSession.roomBoundContext(bobState, aliceState)
            }
        } finally {
            aliceSession.destroy()
            bobSession.destroy()
        }
    }

    @Test
    fun roomBoundSetupRejectsWrongNilAndNoncanonicalInputs() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)
        val issued = issueForBob(bobState)

        for (invalidRoomId in listOf(
            nilId,
            roomId.uppercase(),
            roomId.replace("-", ""),
        )) {
            val signer = pairSigner(aliceSeed)
            assertFailsWith<PairSessionException> {
                createRoomBoundPairSession(
                    aliceState,
                    aliceUserId,
                    aliceDeviceId,
                    bobState,
                    bobUserId,
                    bobDeviceId,
                    groupId,
                    invalidRoomId,
                    issued.wire,
                    signer,
                )
            }
            assertEquals(0, signer.calls)
        }
        for (invalidGroupId in listOf(
            nilId,
            groupId.uppercase(),
            groupId.replace("-", ""),
        )) {
            val signer = pairSigner(aliceSeed)
            assertFailsWith<PairSessionException> {
                createRoomBoundPairSession(
                    aliceState,
                    aliceUserId,
                    aliceDeviceId,
                    bobState,
                    bobUserId,
                    bobDeviceId,
                    invalidGroupId,
                    roomId,
                    issued.wire,
                    signer,
                )
            }
            assertEquals(0, signer.calls)
        }

        assertRejectedBoundJoin(
            bobState,
            aliceState,
            wrongGroupId,
            roomId,
            wrappingKey,
            alterReference = false,
        )
        assertRejectedBoundJoin(
            bobState,
            aliceState,
            groupId,
            wrongRoomId,
            wrappingKey,
            alterReference = false,
        )
        assertRejectedBoundJoin(
            bobState,
            aliceState,
            nilId,
            roomId,
            wrappingKey,
            alterReference = false,
        )
        assertRejectedBoundJoin(
            bobState,
            aliceState,
            groupId,
            nilId,
            wrappingKey,
            alterReference = false,
        )
        assertRejectedBoundJoin(
            bobState,
            aliceState,
            groupId.uppercase(),
            roomId,
            wrappingKey,
            alterReference = false,
        )
        assertRejectedBoundJoin(
            bobState,
            aliceState,
            groupId,
            roomId.uppercase(),
            wrappingKey,
            alterReference = false,
        )
        assertRejectedBoundJoin(
            bobState,
            aliceState,
            groupId.replace("-", ""),
            roomId,
            wrappingKey,
            alterReference = false,
        )
        assertRejectedBoundJoin(
            bobState,
            aliceState,
            groupId,
            roomId.replace("-", ""),
            wrappingKey,
            alterReference = false,
        )
        assertRejectedBoundJoin(
            bobState,
            aliceState,
            groupId,
            roomId,
            wrongWrappingKey,
            alterReference = false,
        )
        assertRejectedBoundJoin(
            bobState,
            aliceState,
            groupId,
            roomId,
            wrappingKey,
            alterReference = true,
        )
    }

    @Test
    fun legacyAndRoomBoundJoinsRejectEachOthersWelcomes() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)

        val boundIssued = issueForBob(bobState)
        val boundCreated = createRoomBoundPairSession(
            aliceState,
            aliceUserId,
            aliceDeviceId,
            bobState,
            bobUserId,
            bobDeviceId,
            groupId,
            roomId,
            boundIssued.wire,
            pairSigner(aliceSeed),
        )
        val boundOwner = boundCreated.session
        try {
            assertFailsWith<PairSessionException> {
                joinPairSession(
                    bobState,
                    bobUserId,
                    bobDeviceId,
                    aliceState,
                    aliceUserId,
                    aliceDeviceId,
                    groupId,
                    boundIssued.sealed,
                    wrappingKey,
                    scope,
                    boundIssued.reference,
                    boundCreated.welcome,
                    boundCreated.ratchetTree,
                )
            }
        } finally {
            boundOwner.destroy()
        }

        val legacyIssued = issueForBob(bobState)
        val legacyCreated = createPairSession(
            aliceState,
            aliceUserId,
            aliceDeviceId,
            bobState,
            bobUserId,
            bobDeviceId,
            groupId,
            legacyIssued.wire,
            pairSigner(aliceSeed),
        )
        val legacyOwner = legacyCreated.session
        try {
            assertFailsWith<PairSessionException> {
                joinRoomBoundPairSession(
                    bobState,
                    bobUserId,
                    bobDeviceId,
                    aliceState,
                    aliceUserId,
                    aliceDeviceId,
                    groupId,
                    roomId,
                    legacyIssued.sealed,
                    wrappingKey,
                    scope,
                    legacyIssued.reference,
                    legacyCreated.welcome,
                    legacyCreated.ratchetTree,
                )
            }
        } finally {
            legacyOwner.destroy()
        }
    }

    @Test
    fun envelopeApiCarriesTwoWayMaxPayloadAndFixedWireHeader() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)
        val (aliceSession, bobSession) = connectBoundPair(aliceState, bobState)
        try {
            val epoch = aliceSession.roomBoundContext(aliceState, bobState).epoch.toLong()
            assertEquals(epoch, bobSession.roomBoundContext(bobState, aliceState).epoch.toLong())

            val maxPlaintext = ByteArray(16 * 1024) { index -> (index % 251).toByte() }
            val aliceSender = pairSigner(aliceSeed)
            val envelope = aliceSession.sendEnvelope(
                aliceState,
                bobState,
                aliceClientMessageId,
                maxPlaintext,
                aliceSender,
            )
            assertTrue(aliceSender.calls > 0)
            assertTrue(envelope.size > 78)
            assertTrue(envelope.size <= 64 * 1024)
            assertFalse(envelope.copyOfRange(78, envelope.size).contentEquals(maxPlaintext))
            assertFalse(envelope.containsSubsequence(aliceSeed.hexToBytes()))
            val expectedAad = canonicalAad(
                roomId,
                groupId,
                epoch,
                aliceDeviceId,
                aliceClientMessageId,
            )
            assertEquals(74, expectedAad.size)
            assertContentEquals(expectedAad, envelope.copyOfRange(0, 74))
            val declared = ByteBuffer.wrap(envelope, 74, 4).int
            assertEquals(envelope.size - 78, declared)
            assertContentEquals(
                maxPlaintext,
                bobSession.decryptEnvelope(
                    bobState,
                    aliceState,
                    aliceClientMessageId,
                    envelope,
                ),
            )
            assertFailsWith<PairSessionException> {
                bobSession.decryptEnvelope(bobState, aliceState, aliceClientMessageId, envelope)
            }

            val replyPlaintext = "hello alice from bob envelope".toByteArray(Charsets.UTF_8)
            val bobSender = pairSigner(bobSeed)
            val reply = bobSession.sendEnvelope(
                bobState,
                aliceState,
                bobClientMessageId,
                replyPlaintext,
                bobSender,
            )
            assertTrue(bobSender.calls > 0)
            assertFalse(reply.containsSubsequence(replyPlaintext))
            assertFalse(reply.containsSubsequence(bobSeed.hexToBytes()))
            val replyAad = canonicalAad(
                roomId,
                groupId,
                epoch,
                bobDeviceId,
                bobClientMessageId,
            )
            assertContentEquals(replyAad, reply.copyOfRange(0, 74))
            assertEquals(reply.size - 78, ByteBuffer.wrap(reply, 74, 4).int)
            assertContentEquals(
                replyPlaintext,
                aliceSession.decryptEnvelope(
                    aliceState,
                    bobState,
                    bobClientMessageId,
                    reply,
                ),
            )
            assertFailsWith<PairSessionException> {
                aliceSession.decryptEnvelope(aliceState, bobState, bobClientMessageId, reply)
            }
        } finally {
            aliceSession.destroy()
            bobSession.destroy()
        }
    }

    @Test
    fun envelopeApiRejectsClientIdsAndBoundsBeforeSignerOrRatchet() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)
        val (aliceSession, bobSession) = connectBoundPair(aliceState, bobState)
        try {
            val invalidIds = listOf(
                nilId,
                aliceClientMessageId.uppercase(),
                aliceClientMessageId.replace("-", ""),
            )
            for (invalidId in invalidIds) {
                val signer = pairSigner(aliceSeed)
                assertFailsWith<PairSessionException> {
                    aliceSession.sendEnvelope(
                        aliceState,
                        bobState,
                        invalidId,
                        "rejected".toByteArray(Charsets.UTF_8),
                        signer,
                    )
                }
                assertEquals(0, signer.calls)
            }
            for (invalidPlaintext in listOf(ByteArray(0), ByteArray(16 * 1024 + 1))) {
                val signer = pairSigner(aliceSeed)
                assertFailsWith<PairSessionException> {
                    aliceSession.sendEnvelope(
                        aliceState,
                        bobState,
                        aliceClientMessageId,
                        invalidPlaintext,
                        signer,
                    )
                }
                assertEquals(0, signer.calls)
            }
            val wrongAliceTrust = trustState(
                aliceUserId,
                aliceDeviceId,
                alicePublicKey,
                version = 8,
            )
            val wrongTrustSigner = pairSigner(aliceSeed)
            assertFailsWith<PairSessionException> {
                aliceSession.sendEnvelope(
                    wrongAliceTrust,
                    bobState,
                    aliceClientMessageId,
                    "rejected".toByteArray(Charsets.UTF_8),
                    wrongTrustSigner,
                )
            }
            assertEquals(0, wrongTrustSigner.calls)

            val plaintext = "client id validation".toByteArray(Charsets.UTF_8)
            val valid = aliceSession.sendEnvelope(
                aliceState,
                bobState,
                aliceClientMessageId,
                plaintext,
                pairSigner(aliceSeed),
            )
            for (invalidId in invalidIds + bobClientMessageId) {
                assertFailsWith<PairSessionException> {
                    bobSession.decryptEnvelope(bobState, aliceState, invalidId, valid)
                }
            }
            val wrongBobTrust = trustState(
                bobUserId,
                bobDeviceId,
                bobPublicKey,
                version = 8,
            )
            assertFailsWith<PairSessionException> {
                bobSession.decryptEnvelope(wrongBobTrust, aliceState, aliceClientMessageId, valid)
            }
            assertContentEquals(
                plaintext,
                bobSession.decryptEnvelope(bobState, aliceState, aliceClientMessageId, valid),
            )
            assertFailsWith<PairSessionException> {
                bobSession.decryptEnvelope(bobState, aliceState, aliceClientMessageId, valid)
            }
        } finally {
            aliceSession.destroy()
            bobSession.destroy()
        }
    }

    @Test
    fun envelopeApiRejectsWrongMetadataAndLengthThenRecovers() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)
        val (aliceSession, bobSession) = connectBoundPair(aliceState, bobState)
        try {
            val epoch = aliceSession.roomBoundContext(aliceState, bobState).epoch.toLong()
            val plaintext = "metadata and length rejection".toByteArray(Charsets.UTF_8)
            val envelope = aliceSession.sendEnvelope(
                aliceState,
                bobState,
                aliceClientMessageId,
                plaintext,
                pairSigner(aliceSeed),
            )
            val payloadLength = envelope.size - 78
            val malformed = mutableListOf<Pair<String, ByteArray>>()

            malformed += "wrong room" to envelope.copyOf().also {
                uuidBytes(wrongRoomId).copyInto(it, destinationOffset = 1)
            }
            malformed += "wrong group" to envelope.copyOf().also {
                uuidBytes(wrongGroupId).copyInto(it, destinationOffset = 17)
            }
            malformed += "wrong epoch" to envelope.copyOf().also {
                ByteBuffer.wrap(it).putLong(33, epoch + 1)
            }
            malformed += "wrong sender" to envelope.copyOf().also {
                uuidBytes(bobDeviceId).copyInto(it, destinationOffset = 41)
            }
            malformed += "wrong client id" to envelope.copyOf().also {
                uuidBytes(bobClientMessageId).copyInto(it, destinationOffset = 57)
            }
            malformed += "wrong content type" to envelope.copyOf().also { it[73] = 2 }
            malformed += "wrong version" to envelope.copyOf().also { it[0] = 2 }
            malformed += "zero length" to envelope.copyOf().also {
                ByteBuffer.wrap(it).putInt(74, 0)
            }
            malformed += "short declared length" to envelope.copyOf().also {
                ByteBuffer.wrap(it).putInt(74, payloadLength - 1)
            }
            malformed += "long declared length" to envelope.copyOf().also {
                ByteBuffer.wrap(it).putInt(74, payloadLength + 1)
            }
            malformed += "oversized declared length" to envelope.copyOf().also {
                ByteBuffer.wrap(it).putInt(74, 64 * 1024)
            }
            malformed += "truncated payload" to envelope.copyOf(envelope.size - 1)
            malformed += "trailing byte" to envelope + byteArrayOf(0)
            malformed += "header only" to envelope.copyOf(78)
            malformed += "empty envelope" to ByteArray(0)
            malformed += "short malformed envelope" to ByteArray(10)
            malformed += "oversized envelope" to ByteArray(64 * 1024 + 1)
            malformed += "tampered payload" to envelope.copyOf().also {
                it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte()
            }

            for ((_, malformedEnvelope) in malformed) {
                assertFailsWith<PairSessionException> {
                    bobSession.decryptEnvelope(
                        bobState,
                        aliceState,
                        aliceClientMessageId,
                        malformedEnvelope,
                    )
                }
            }
            assertContentEquals(
                plaintext,
                bobSession.decryptEnvelope(bobState, aliceState, aliceClientMessageId, envelope),
            )
            assertFailsWith<PairSessionException> {
                bobSession.decryptEnvelope(bobState, aliceState, aliceClientMessageId, envelope)
            }
        } finally {
            aliceSession.destroy()
            bobSession.destroy()
        }
    }

    @Test
    fun envelopeApiRejectsLegacyAndRawMixWithoutFallback() {
        val aliceState = trustState(aliceUserId, aliceDeviceId, alicePublicKey)
        val bobState = trustState(bobUserId, bobDeviceId, bobPublicKey)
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
        val legacyAlice = created.session
        val legacyBob = joinPairSession(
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
        val (boundAlice, boundBob) = connectBoundPair(aliceState, bobState)
        try {
            val legacySigner = pairSigner(aliceSeed)
            assertFailsWith<PairSessionException> {
                legacyAlice.sendEnvelope(
                    aliceState,
                    bobState,
                    aliceClientMessageId,
                    "legacy envelope rejected".toByteArray(Charsets.UTF_8),
                    legacySigner,
                )
            }
            assertEquals(0, legacySigner.calls)

            val envelopePlaintext = "bound envelope for raw mix".toByteArray(Charsets.UTF_8)
            val envelope = boundAlice.sendEnvelope(
                aliceState,
                bobState,
                aliceClientMessageId,
                envelopePlaintext,
                pairSigner(aliceSeed),
            )
            assertFailsWith<PairSessionException> {
                legacyBob.decryptEnvelope(
                    bobState,
                    aliceState,
                    aliceClientMessageId,
                    envelope,
                )
            }

            val legacyAad = "legacy/aad".toByteArray(Charsets.UTF_8)
            val legacyReply = legacyAlice.send(
                aliceState,
                bobState,
                legacyAad,
                "legacy raw still works".toByteArray(Charsets.UTF_8),
                pairSigner(aliceSeed),
            )
            assertContentEquals(
                "legacy raw still works".toByteArray(Charsets.UTF_8),
                legacyBob.decrypt(bobState, aliceState, legacyAad, legacyReply),
            )

            val epoch = boundAlice.roomBoundContext(aliceState, bobState).epoch.toLong()
            val boundAad = canonicalAad(
                roomId,
                groupId,
                epoch,
                aliceDeviceId,
                aliceClientMessageId,
            )
            assertFailsWith<PairSessionException> {
                boundBob.decrypt(bobState, aliceState, boundAad, envelope)
            }
            assertContentEquals(
                envelopePlaintext,
                boundBob.decryptEnvelope(
                    bobState,
                    aliceState,
                    aliceClientMessageId,
                    envelope,
                ),
            )

            val rawPlaintext = "raw bound message".toByteArray(Charsets.UTF_8)
            val raw = boundAlice.send(
                aliceState,
                bobState,
                boundAad,
                rawPlaintext,
                pairSigner(aliceSeed),
            )
            assertFailsWith<PairSessionException> {
                boundBob.decryptEnvelope(
                    bobState,
                    aliceState,
                    aliceClientMessageId,
                    raw,
                )
            }
            assertContentEquals(
                rawPlaintext,
                boundBob.decrypt(bobState, aliceState, boundAad, raw),
            )
        } finally {
            legacyAlice.destroy()
            legacyBob.destroy()
            boundAlice.destroy()
            boundBob.destroy()
        }
    }
}
