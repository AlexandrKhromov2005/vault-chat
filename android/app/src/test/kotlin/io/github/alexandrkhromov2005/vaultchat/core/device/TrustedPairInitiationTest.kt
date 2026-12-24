package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustDto
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustPublishRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.Gateway
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionStore
import io.github.alexandrkhromov2005.vaultchat.core.session.StoredSession
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.SecureRandom
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode

@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class TrustedPairInitiationTest {
    private val dir = Files.createTempDirectory("vault-trusted-pair-initiation").toFile()
    private val vector = Json.parseToJsonElement(
        File(requireNotNull(System.getProperty("vault.trust.vector"))).readText(),
    ).jsonObject

    private fun JsonObject.text(name: String) = getValue(name).jsonPrimitive.content

    private val account = vector.text("user_id")
    private val ownDevice = vector.text("old_device_id")
    private val peerAccount = "00000000-0000-4000-8000-0000000000b0"
    private val peerDevice = vector.text("new_device_id")
    private val thirdDevice = "00000000-0000-4000-8000-0000000000e0"
    private val ownPublicKey = vector.text("old_public_key")
    private val peerPublicKey = vector.text("new_public_key")

    private val roomId = "00000000-0000-4000-8000-0000000000c0"
    private val groupId = "00000000-0000-4000-8000-0000000000d0"
    private val wrongRoomId = "00000000-0000-4000-8000-0000000000c1"
    private val wrongGroupId = "00000000-0000-4000-8000-0000000000d1"
    private val nilUuid = "00000000-0000-0000-0000-000000000000"
    private val clientMessageOne = "00000000-0000-4000-8000-000000000001"
    private val clientMessageTwo = "00000000-0000-4000-8000-000000000002"
    private val takePath = "/api/v1/rooms/$roomId/key-packages/take"
    private val aad = "pair/aad".encodeToByteArray()

    private val ownIdentityCipher = SyntheticJceCipher()
    private val peerIdentityCipher = SyntheticJceCipher()
    private val ownTrustCipher = SyntheticJceCipher()
    private val initiatorPeerTrustCipher = SyntheticJceCipher()
    private val peerOwnTrustCipher = SyntheticJceCipher()
    private val peerViewOwnTrustCipher = SyntheticJceCipher()
    private val peerWrappingCipher = SyntheticJceCipher()

    private val serverNow = Instant.parse("2026-12-23T12:00:00Z")
    private var deviceNow = serverNow.toEpochMilli()
    private var deviceElapsed = 1_000_000L
    private val mockServer = MockWebServer()
    private val recorded = Collections.synchronizedList(mutableListOf<RecordedRequest>())
    private val handlers = mutableMapOf<String, (RecordedRequest) -> MockResponse>()
    private val refreshes = AtomicInteger()
    private val sessionStore = TestSessionStore()
    private val peerSessionStore = TestSessionStore()

    private lateinit var serverText: String
    private lateinit var sessions: SessionManager
    private lateinit var session: SessionState.SignedIn
    private lateinit var peerSessions: SessionManager
    private lateinit var peerSession: SessionState.SignedIn
    private lateinit var checkSession: () -> Unit
    private lateinit var peerCheckSession: () -> Unit

    private lateinit var issuedWire: ByteArray
    private lateinit var issuedRef: String
    private lateinit var issuedWireHex: String
    private lateinit var issuedDigest: String
    private lateinit var issuedTrustVersion: String
    private lateinit var issuedNotBefore: String
    private lateinit var issuedNotAfter: String

    private fun state(
        userId: String,
        version: Int,
        deviceId: String,
        publicKey: String,
        revoked: Boolean,
    ): String =
        """{"user_id":"$userId","version":$version,"entries":[{"device_id":"$deviceId","public_key":"$publicKey","revoked":$revoked}],"challenge_tombstones":[]}"""

    private fun ownState(
        version: Int = 1,
        revoked: Boolean = false,
        deviceId: String = ownDevice,
        publicKey: String = ownPublicKey,
    ): String = state(account, version, deviceId, publicKey, revoked)

    private fun peerState(
        version: Int = 1,
        revoked: Boolean = false,
        deviceId: String = peerDevice,
        publicKey: String = peerPublicKey,
    ): String = state(peerAccount, version, deviceId, publicKey, revoked)

    private fun ownIdentity() = EncryptedFileDeviceIdentityStore(
        File(dir, "own-identity"), serverText, account, ownIdentityCipher,
        random = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                vector.text("old_signing_key").hexToByteArray().copyInto(bytes)
            }
        },
        newDeviceId = { ownDevice },
    )

    private fun peerIdentity() = EncryptedFileDeviceIdentityStore(
        File(dir, "peer-identity"), serverText, peerAccount, peerIdentityCipher,
        random = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                vector.text("new_signing_key").hexToByteArray().copyInto(bytes)
            }
        },
        newDeviceId = { peerDevice },
    )

    private fun trustApiFor(
        sessionManager: SessionManager,
        expected: SessionState.SignedIn,
    ) = object : DeviceTrustApi {
        override fun isCurrentSession(session: SessionState.SignedIn) =
            session === expected && sessionManager.state.value === expected

        override suspend fun get(session: SessionState.SignedIn, userId: String): DeviceTrustDto =
            error("unexpected network")

        override suspend fun publish(
            session: SessionState.SignedIn,
            request: DeviceTrustPublishRequest,
        ): DeviceTrustDto = error("unexpected network")
    }

    private fun ownTrustStore() = TrustStore(
        File(dir, "own-trust"), serverText, account, account, ownTrustCipher, checkSession,
    )

    private fun initiatorPeerTrustStore() = TrustStore(
        File(dir, "initiator-peer-trust"), serverText, account, peerAccount,
        initiatorPeerTrustCipher, checkSession,
    )

    private fun peerOwnTrustStore() = TrustStore(
        File(dir, "peer-own-trust"), serverText, peerAccount, peerAccount,
        peerOwnTrustCipher, peerCheckSession,
    )

    private fun peerViewOwnTrustStore() = TrustStore(
        File(dir, "peer-view-own-trust"), serverText, peerAccount, account,
        peerViewOwnTrustCipher, peerCheckSession,
    )

    private fun ownTrust() = DeviceTrustManager(
        ownTrustStore(), trustApiFor(sessions, session), NativeTrust,
        IdentityTrustSigner(ownIdentity()), serverText, account, account,
    )

    private fun peerTrust() = DeviceTrustManager(
        initiatorPeerTrustStore(), trustApiFor(sessions, session), NativeTrust,
        IdentityTrustSigner(ownIdentity()), serverText, account, peerAccount,
    )

    private fun peerOwnTrust() = DeviceTrustManager(
        peerOwnTrustStore(), trustApiFor(peerSessions, peerSession), NativeTrust,
        IdentityTrustSigner(peerIdentity()), serverText, peerAccount, peerAccount,
    )

    private fun peerViewOwnTrust() = DeviceTrustManager(
        peerViewOwnTrustStore(), trustApiFor(peerSessions, peerSession), NativeTrust,
        IdentityTrustSigner(peerIdentity()), serverText, peerAccount, account,
    )

    private fun peerJournal(deviceId: String = peerDevice) = KeyPackageJournal(
        File(dir, "peer-journal"),
        KeyPackageJournalStorage.scopeId(serverText, peerAccount, deviceId),
        peerCheckSession,
        Dispatchers.IO,
    )

    private fun peerWrapper(
        deviceId: String = peerDevice,
        db: File = peerJournal(deviceId).databaseFile,
    ) = KeyPackageWrappingKeyStore(
        File(dir, "peer-wrapping"),
        KeyPackageJournalStorage.scopeId(serverText, peerAccount, deviceId),
        db,
        peerWrappingCipher,
        peerCheckSession,
    )

    private fun peerIssuance() = KeyPackageIssuanceManager(
        serverText, peerAccount, peerAccount, peerSession, peerIdentity(), peerOwnTrust(),
        { id -> peerJournal(id) }, { id, db -> peerWrapper(id, db) }, peerCheckSession,
    )

    private fun peerJoinManager() = TrustedPairJoinManager(
        serverText, peerAccount, account, peerSession, peerIdentity(),
        peerOwnTrust(), peerViewOwnTrust(),
        { id -> peerJournal(id) }, { id, db -> peerWrapper(id, db) }, peerCheckSession,
    )

    private fun initiation() = TrustedPairInitiationManager(
        server = serverText,
        accountId = account,
        peerUserId = peerAccount,
        capturedSession = session,
        sessions = sessions,
        identityStore = ownIdentity(),
        ownTrust = ownTrust(),
        peerTrust = peerTrust(),
        checkSession = checkSession,
    )

    @Before fun setUp() {
        runBlocking {
            mockServer.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    recorded += request
                    val handler = handlers[request.url.encodedPath]
                        ?: return errorResponse(404, "not_found", "not found")
                    return handler(request)
                }
            }
            mockServer.start()
            val address = ServerAddress.parse(
                "http://127.0.0.1:${mockServer.port}",
                allowLocalCleartext = true,
            )
            serverText = address.toString()
            val http = OkHttpClient.Builder().callTimeout(5, TimeUnit.SECONDS).build()
            sessions = SessionManager(
                sessionStore, Gateway(http), allowLocalCleartext = true,
                now = { deviceNow }, elapsed = { deviceElapsed },
            )
            peerSessions = SessionManager(
                peerSessionStore, Gateway(http), allowLocalCleartext = true,
                now = { deviceNow }, elapsed = { deviceElapsed },
            )
            handlers["/api/v1/auth/login"] = { tokenPair(0) }
            handlers["/api/v1/auth/me"] = { userResponse() }
            handlers["/api/v1/auth/refresh"] = { tokenPair(refreshes.incrementAndGet()) }
            handlers["/api/v1/auth/logout"] = { MockResponse.Builder().code(204).build() }

            sessions.login(address, "alice@example.org", "password1")
            session = sessions.state.value as SessionState.SignedIn
            assertEquals(account, session.userId)
            checkSession = {
                if (sessions.state.value !== session) throw DeviceIdentityUnauthenticatedException()
            }

            peerSessionStore.session = StoredSession(serverText, peerAccount, "bob", "peer-refresh")
            peerSessions.restore()
            peerSession = peerSessions.state.value as SessionState.SignedIn
            assertEquals(peerAccount, peerSession.userId)
            peerCheckSession = {
                if (peerSessions.state.value !== peerSession) throw DeviceIdentityUnauthenticatedException()
            }

            val ownStore = ownIdentity()
            val ownLocal = ownStore.create()
            ownStore.markRegistered(ownLocal.deviceId, ownLocal.publicKey, "2026-12-18T12:00:00Z")
            val peerStore = peerIdentity()
            val peerLocal = peerStore.create()
            peerStore.markRegistered(peerLocal.deviceId, peerLocal.publicKey, "2026-12-18T12:00:00Z")

            ownTrust().bootstrap(session, ownState())
            peerTrust().bootstrap(session, peerState())
            peerOwnTrust().bootstrap(peerSession, peerState())
            peerViewOwnTrust().bootstrap(peerSession, ownState())

            val issued = peerIssuance().issue()
            issuedWire = issued.wire.copyOf()
            issuedRef = issued.ref
            issuedWireHex = issuedWire.toHexString()
            issuedDigest = DeviceIdentityCrypto.sha256Hex(issuedWire)
            val metadata = Json.parseToJsonElement(
                peerOwnTrust().keyPackageMetadata(peerSession, peerDevice, issuedWireHex),
            ).jsonObject
            assertEquals(issuedRef, metadata.getValue("ref").jsonPrimitive.content)
            issuedTrustVersion = metadata.getValue("trust_version").jsonPrimitive.content
            issuedNotBefore = metadata.getValue("not_before").jsonPrimitive.content
            issuedNotAfter = metadata.getValue("not_after").jsonPrimitive.content

            handlers[takePath] = { takeResponse() }
            recorded.clear()
        }
    }

    @After fun cleanup() {
        mockServer.close()
        if (::issuedWire.isInitialized) issuedWire.fill(0)
        dir.deleteRecursively()
    }

    @Test fun initiatesPairJoinsPeerAndExchangesProtectedMessages() = runBlocking {
        var initiated: TrustedPairInitiationResult? = null
        var peerReceiver: TrustedPairReceiver? = null
        try {
            val result = initiation().initiate(roomId, peerDevice, groupId)
            initiated = result

            assertEquals(roomId, result.roomId)
            assertEquals(groupId, result.groupId)
            assertEquals(peerAccount, result.peerUserId)
            assertEquals(peerDevice, result.peerDeviceId)
            assertEquals(issuedRef, result.ref)
            assertTrue(result.commit.isNotEmpty())
            assertTrue(result.welcome.isNotEmpty())
            assertTrue(result.ratchetTree.isNotEmpty())

            assertEquals(1, recorded.size)
            val request = recorded.single()
            assertEquals("POST", request.method)
            assertEquals(takePath, request.url.encodedPath)
            assertEquals("Bearer access-0", request.headers["Authorization"])
            assertEquals(
                """{"peer_device_id":"$peerDevice","peer_trust_version":"$issuedTrustVersion"}""",
                request.body?.utf8(),
            )

            val joined = peerJoinManager().join(
                peerDeviceId = ownDevice,
                groupId = groupId,
                ref = issuedRef,
                welcome = result.welcome,
                ratchetTree = result.ratchetTree,
            )
            peerReceiver = joined
            assertNull(peerJournal().readPendingWire(issuedRef, issuedTrustVersion.toLong()))

            val outbound = "hello from initiator".encodeToByteArray()
            val sealedOutbound = result.receiver.send(aad, outbound)
            assertFalse(sealedOutbound.contentEquals(outbound))
            assertArrayEquals(outbound, joined.decrypt(aad, sealedOutbound))

            val inbound = "hello from peer".encodeToByteArray()
            val sealedInbound = joined.send(aad, inbound)
            assertArrayEquals(inbound, result.receiver.decrypt(aad, sealedInbound))

            assertEquals(1, recorded.size)
        } finally {
            peerReceiver?.close()
            initiated?.close()
        }
    }

    @Test fun rejectsUnknownRevokedOrPendingTrustWithoutAnyRequest() = runBlocking<Unit> {
        val own = ownTrustStore()
        val ownBefore = own.load()
        val peer = initiatorPeerTrustStore()
        val peerBefore = peer.load()

        val unknown = DeviceTrustSnapshot(
            DeviceTrustAccepted(peerState(version = 2, deviceId = thirdDevice), 2uL),
            null,
        )
        peer.compareAndWrite(peerBefore, unknown)
        assertTrue(
            failureOf { initiation().initiate(roomId, peerDevice, groupId) }
                is DeviceTrustConflictException,
        )
        assertTrue(recorded.isEmpty())
        peer.compareAndWrite(unknown, peerBefore)

        val revoked = DeviceTrustSnapshot(
            DeviceTrustAccepted(peerState(version = 2, revoked = true), 2uL),
            null,
        )
        peer.compareAndWrite(peerBefore, revoked)
        assertTrue(
            failureOf { initiation().initiate(roomId, peerDevice, groupId) }
                is DeviceTrustConflictException,
        )
        assertTrue(recorded.isEmpty())
        peer.compareAndWrite(revoked, peerBefore)

        val peerPending = peerBefore.copy(
            pending = DeviceTrustPending(
                DeviceTrustOperation.ADD, 1uL, 2uL, peerState(version = 2), "ab", "cd",
            ),
        )
        peer.compareAndWrite(peerBefore, peerPending)
        assertTrue(
            failureOf { initiation().initiate(roomId, peerDevice, groupId) }
                is DeviceTrustConflictException,
        )
        assertTrue(recorded.isEmpty())
        peer.compareAndWrite(peerPending, peerBefore)

        val ownPending = ownBefore.copy(
            pending = DeviceTrustPending(
                DeviceTrustOperation.ADD, 1uL, 2uL, ownState(version = 2), "ab", "cd",
            ),
        )
        own.compareAndWrite(ownBefore, ownPending)
        assertTrue(
            failureOf { initiation().initiate(roomId, peerDevice, groupId) }
                is DeviceTrustConflictException,
        )
        assertTrue(recorded.isEmpty())
        own.compareAndWrite(ownPending, ownBefore)
    }

    @Test fun rejectsTamperedTakeResponseAfterSingleRequest() = runBlocking {
        val tamperedWire = issuedWire.copyOf()
        tamperedWire[tamperedWire.lastIndex] = (tamperedWire.last().toInt() xor 1).toByte()
        try {
            val tamperedWireHex = tamperedWire.toHexString()
            val tamperedDigest = DeviceIdentityCrypto.sha256Hex(tamperedWire)
            val cases = listOf(
                Triple(
                    "tampered reference",
                    mapOf("reference" to "f".repeat(64)),
                    TrustedPairInitiationException::class.java,
                ),
                Triple(
                    "tampered digest",
                    mapOf("wire_digest" to "0".repeat(64)),
                    TrustedPairInitiationException::class.java,
                ),
                Triple(
                    "tampered wire",
                    mapOf("wire" to tamperedWireHex, "wire_digest" to tamperedDigest),
                    DeviceTrustException::class.java,
                ),
                Triple(
                    "stale trust",
                    mapOf("trust_version" to "0"),
                    TrustedPairInitiationException::class.java,
                ),
                Triple(
                    "wrong trust version",
                    mapOf("trust_version" to "2"),
                    TrustedPairInitiationException::class.java,
                ),
                Triple(
                    "wrong peer",
                    mapOf("user_id" to account),
                    TrustedPairInitiationException::class.java,
                ),
                Triple(
                    "wrong device",
                    mapOf("device_id" to ownDevice),
                    TrustedPairInitiationException::class.java,
                ),
            )
            for ((label, overrides, expected) in cases) {
                val prior = recorded.size
                handlers[takePath] = { takeResponse(overrides) }
                val failure = failureOf { initiation().initiate(roomId, peerDevice, groupId) }
                assertTrue(
                    "expected ${expected.simpleName} for $label, got $failure",
                    expected.isInstance(failure),
                )
                assertEquals("$label must make exactly one request", prior + 1, recorded.size)
                val request = recorded[prior]
                assertEquals("POST", request.method)
                assertEquals(takePath, request.url.encodedPath)
            }
        } finally {
            tamperedWire.fill(0)
        }
    }

    @Test fun rejectsLogoutDuringRequest() = runBlocking {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val cleared = CountDownLatch(1)
        handlers[takePath] = {
            started.countDown()
            if (!release.await(5, TimeUnit.SECONDS)) error("take response timed out")
            takeResponse()
        }
        val attempt = async(Dispatchers.IO) {
            try {
                val result = initiation().initiate(roomId, peerDevice, groupId)
                result.close()
                null
            } catch (e: Throwable) {
                e
            }
        }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS))
            sessionStore.onClear = { cleared.countDown() }
            val logout = async(Dispatchers.IO, start = CoroutineStart.UNDISPATCHED) {
                sessions.logout()
            }
            assertTrue(cleared.await(5, TimeUnit.SECONDS))
            assertEquals(SessionState.SignedOut(SessionState.Reason.LOGOUT), sessions.state.value)
            release.countDown()
            val failure = attempt.await()
            logout.await()

            assertTrue("expected ApiException, got $failure", failure is ApiException)
            assertEquals(401, (failure as ApiException).status)
            assertEquals("unauthenticated", failure.code)
            assertEquals(1, recorded.count { it.url.encodedPath == takePath })
            assertEquals(0, recorded.count { it.url.encodedPath == "/api/v1/auth/refresh" })
            assertEquals(0, refreshes.get())
        } finally {
            release.countDown()
        }
    }

    @Test fun rejectsTrustChangeDuringRequest() = runBlocking {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        handlers[takePath] = {
            started.countDown()
            if (!release.await(5, TimeUnit.SECONDS)) error("take response timed out")
            takeResponse()
        }
        val attempt = async(Dispatchers.IO) {
            try {
                val result = initiation().initiate(roomId, peerDevice, groupId)
                result.close()
                null
            } catch (e: Throwable) {
                e
            }
        }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS))
            val peer = initiatorPeerTrustStore()
            val before = peer.load()
            val changed = DeviceTrustSnapshot(
                DeviceTrustAccepted(peerState(version = 2, revoked = true), 2uL),
                null,
            )
            peer.compareAndWrite(before, changed)
            release.countDown()
            val failure = attempt.await()

            assertTrue("expected trust conflict, got $failure", failure is DeviceTrustConflictException)
            assertEquals(1, recorded.count { it.url.encodedPath == takePath })
            assertEquals(0, recorded.count { it.url.encodedPath == "/api/v1/auth/refresh" })
        } finally {
            release.countDown()
        }
    }

    @Test fun roomBoundPairInitiatesJoinsConsumesJournalAndUsesCanonicalAadTwoWay() = runBlocking {
        val fresh = issueFreshPackage()
        handlers[takePath] = { takeResponse(fresh) }
        var initiated: TrustedPairInitiationResult? = null
        var peerReceiver: TrustedPairReceiver? = null
        try {
            val result = initiation().initiateRoomBound(roomId, peerDevice, groupId)
            initiated = result

            assertEquals(roomId, result.roomId)
            assertEquals(groupId, result.groupId)
            assertEquals(peerAccount, result.peerUserId)
            assertEquals(peerDevice, result.peerDeviceId)
            assertEquals(fresh.ref, result.ref)
            assertTrue(result.commit.isNotEmpty())
            assertTrue(result.welcome.isNotEmpty())
            assertTrue(result.ratchetTree.isNotEmpty())

            assertEquals(1, recorded.size)
            val request = recorded.single()
            assertEquals("POST", request.method)
            assertEquals(takePath, request.url.encodedPath)
            assertEquals("Bearer access-0", request.headers["Authorization"])
            assertEquals(
                """{"peer_device_id":"$peerDevice","peer_trust_version":"${fresh.trustVersion}"}""",
                request.body?.utf8(),
            )
            assertPending(fresh)

            val initiatorContext = result.receiver.roomBoundContext()
            assertRoomBoundContext(initiatorContext, expectedSelfDeviceId = ownDevice)
            assertTrue(initiatorContext.epoch > 0uL)

            val joined = peerJoinManager().joinRoomBound(
                roomId = roomId,
                peerDeviceId = ownDevice,
                groupId = groupId,
                ref = fresh.ref,
                welcome = result.welcome,
                ratchetTree = result.ratchetTree,
            )
            peerReceiver = joined
            assertTombstoned(fresh)

            val peerContext = joined.roomBoundContext()
            assertRoomBoundContext(peerContext, expectedSelfDeviceId = peerDevice)
            assertEquals(initiatorContext.epoch, peerContext.epoch)

            val epoch = initiatorContext.epoch
            val aadToPeer = canonicalAad(epoch, ownDevice, clientMessageOne)
            assertEquals(74, aadToPeer.size)
            assertEquals(1, aadToPeer[0].toInt())
            assertArrayEquals(roomId.replace("-", "").hexToByteArray(), aadToPeer.copyOfRange(1, 17))
            assertArrayEquals(groupId.replace("-", "").hexToByteArray(), aadToPeer.copyOfRange(17, 33))
            val expectedEpoch = ByteArray(8)
            for (index in 0 until 8) {
                expectedEpoch[index] = (epoch shr (8 * (7 - index))).toByte()
            }
            assertArrayEquals(expectedEpoch, aadToPeer.copyOfRange(33, 41))
            assertArrayEquals(ownDevice.replace("-", "").hexToByteArray(), aadToPeer.copyOfRange(41, 57))
            assertArrayEquals(
                clientMessageOne.replace("-", "").hexToByteArray(),
                aadToPeer.copyOfRange(57, 73),
            )
            assertEquals(1, aadToPeer[73].toInt())

            val outbound = "hello from room-bound initiator".encodeToByteArray()
            val sealedOutbound = result.receiver.send(aadToPeer, outbound)
            assertFalse(sealedOutbound.contentEquals(outbound))
            assertArrayEquals(outbound, joined.decrypt(aadToPeer, sealedOutbound))

            val aadToInitiator = canonicalAad(epoch, peerDevice, clientMessageTwo)
            val inbound = "hello from room-bound peer".encodeToByteArray()
            val sealedInbound = joined.send(aadToInitiator, inbound)
            assertFalse(sealedInbound.contentEquals(inbound))
            assertArrayEquals(inbound, result.receiver.decrypt(aadToInitiator, sealedInbound))

            assertEquals(1, recorded.size)
        } finally {
            peerReceiver?.close()
            initiated?.close()
        }
    }

    @Test fun roomBoundRejectsWrongRoomGroupAndMalformedAadThenRecoversAndRejectsReplay() = runBlocking {
        val fresh = issueFreshPackage()
        handlers[takePath] = { takeResponse(fresh) }
        var initiated: TrustedPairInitiationResult? = null
        var peerReceiver: TrustedPairReceiver? = null
        try {
            val result = initiation().initiateRoomBound(roomId, peerDevice, groupId)
            initiated = result
            val joined = peerJoinManager().joinRoomBound(
                roomId = roomId,
                peerDeviceId = ownDevice,
                groupId = groupId,
                ref = fresh.ref,
                welcome = result.welcome,
                ratchetTree = result.ratchetTree,
            )
            peerReceiver = joined
            val epoch = joined.roomBoundContext().epoch
            val validAad = canonicalAad(epoch, ownDevice, clientMessageOne)
            val plaintext = "valid after rejected AAD".encodeToByteArray()
            val ciphertext = result.receiver.send(validAad, plaintext)

            val invalidAads = listOf(
                "wrong room" to canonicalAad(epoch, ownDevice, clientMessageOne, room = wrongRoomId),
                "wrong group" to canonicalAad(epoch, ownDevice, clientMessageOne, group = wrongGroupId),
                "wrong epoch" to canonicalAad(epoch + 1uL, ownDevice, clientMessageOne),
                "wrong sender" to canonicalAad(epoch, peerDevice, clientMessageOne),
                "nil room" to canonicalAad(epoch, ownDevice, clientMessageOne, room = nilUuid),
                "nil group" to canonicalAad(epoch, ownDevice, clientMessageOne, group = nilUuid),
                "nil sender" to canonicalAad(epoch, nilUuid, clientMessageOne),
                "nil client message" to canonicalAad(epoch, ownDevice, nilUuid),
                "empty" to ByteArray(0),
                "short" to byteArrayOf(1, 2, 3),
                "truncated" to validAad.copyOf(73),
                "trailing" to validAad + byteArrayOf(0),
                "bad version" to validAad.copyOf().also { it[0] = 2 },
                "bad content type" to validAad.copyOf().also { it[73] = 2 },
            )
            for ((label, invalidAad) in invalidAads) {
                val failure = failureOf { joined.decrypt(invalidAad, ciphertext) }
                assertTrue("$label must be rejected, got $failure", failure is TrustedPairJoinException)
            }

            assertArrayEquals(plaintext, joined.decrypt(validAad, ciphertext))
            val replay = failureOf { joined.decrypt(validAad, ciphertext) }
            assertTrue("replay must be rejected, got $replay", replay is TrustedPairJoinException)
        } finally {
            peerReceiver?.close()
            initiated?.close()
        }
    }

    @Test fun roomBoundReceiverSendFailureClosesSession() = runBlocking {
        val fresh = issueFreshPackage()
        handlers[takePath] = { takeResponse(fresh) }
        var initiated: TrustedPairInitiationResult? = null
        var peerReceiver: TrustedPairReceiver? = null
        try {
            val result = initiation().initiateRoomBound(roomId, peerDevice, groupId)
            initiated = result
            val joined = peerJoinManager().joinRoomBound(
                roomId = roomId,
                peerDeviceId = ownDevice,
                groupId = groupId,
                ref = fresh.ref,
                welcome = result.welcome,
                ratchetTree = result.ratchetTree,
            )
            peerReceiver = joined
            val epoch = joined.roomBoundContext().epoch
            val validInitiatorAad = canonicalAad(epoch, ownDevice, clientMessageOne)
            val ciphertextToPeer = result.receiver.send(validInitiatorAad, "before close".encodeToByteArray())
            val invalidAad = byteArrayOf(1, 2, 3)

            val peerSendFailure = failureOf {
                joined.send(invalidAad, "must reject".encodeToByteArray())
            }
            assertTrue(
                "expected TrustedPairJoinException, got $peerSendFailure",
                peerSendFailure is TrustedPairJoinException,
            )
            val peerContextFailure = failureOf { joined.roomBoundContext() }
            assertTrue("closed receiver must reject context", peerContextFailure is TrustedPairJoinException)
            val peerClosedSend = failureOf {
                joined.send(validInitiatorAad, "closed".encodeToByteArray())
            }
            assertTrue("closed receiver must reject send", peerClosedSend is TrustedPairJoinException)
            val peerClosedDecrypt = failureOf { joined.decrypt(validInitiatorAad, ciphertextToPeer) }
            assertTrue("closed receiver must reject decrypt", peerClosedDecrypt is TrustedPairJoinException)

            val initiatorSendFailure = failureOf {
                result.receiver.send(invalidAad, "must reject".encodeToByteArray())
            }
            assertTrue(
                "expected TrustedPairJoinException, got $initiatorSendFailure",
                initiatorSendFailure is TrustedPairJoinException,
            )
            val initiatorContextFailure = failureOf { result.receiver.roomBoundContext() }
            assertTrue("closed sender must reject context", initiatorContextFailure is TrustedPairJoinException)
        } finally {
            peerReceiver?.close()
            initiated?.close()
        }
    }

    @Test fun roomBoundEnvelopesCarryMaxPlaintextValidateHeadersAndRejectMalformedReplayAndLegacy() = runBlocking {
        val fresh = issueFreshPackage()
        handlers[takePath] = { takeResponse(fresh) }
        // Include a hexadecimal letter so the uppercase negative case is genuinely invalid.
        val envelopeId = "00000000-0000-4000-8000-0000000000a3"
        var initiated: TrustedPairInitiationResult? = null
        var peerReceiver: TrustedPairReceiver? = null
        var legacyInitiated: TrustedPairInitiationResult? = null
        var legacyPeer: TrustedPairReceiver? = null
        try {
            val result = initiation().initiateRoomBound(roomId, peerDevice, groupId)
            initiated = result
            val joined = peerJoinManager().joinRoomBound(
                roomId = roomId,
                peerDeviceId = ownDevice,
                groupId = groupId,
                ref = fresh.ref,
                welcome = result.welcome,
                ratchetTree = result.ratchetTree,
            )
            peerReceiver = joined
            val epoch = result.receiver.roomBoundContext().epoch
            assertEquals(epoch, joined.roomBoundContext().epoch)

            val maxPlaintext = ByteArray(16 * 1024) { index -> (index % 251).toByte() }
            val outbound = result.receiver.sendEnvelope(clientMessageOne, maxPlaintext)
            assertTrue(outbound.size > 78)
            assertTrue(outbound.size <= 64 * 1024)
            assertFalse(outbound.contentEquals(maxPlaintext))
            assertArrayEquals(canonicalAad(epoch, ownDevice, clientMessageOne), outbound.copyOfRange(0, 74))
            assertEquals(outbound.size - 78, ByteBuffer.wrap(outbound, 74, 4).int)
            assertArrayEquals(maxPlaintext, joined.decryptEnvelope(clientMessageOne, outbound))
            assertTrue(failureOf { joined.decryptEnvelope(clientMessageOne, outbound) } is TrustedPairJoinException)

            val replyPlaintext = "hello from room-bound peer envelope".encodeToByteArray()
            val reply = joined.sendEnvelope(clientMessageTwo, replyPlaintext)
            assertArrayEquals(canonicalAad(epoch, peerDevice, clientMessageTwo), reply.copyOfRange(0, 74))
            assertEquals(reply.size - 78, ByteBuffer.wrap(reply, 74, 4).int)
            assertArrayEquals(replyPlaintext, result.receiver.decryptEnvelope(clientMessageTwo, reply))
            assertTrue(failureOf { result.receiver.decryptEnvelope(clientMessageTwo, reply) } is TrustedPairJoinException)

            val plaintext = "envelope metadata and length validation".encodeToByteArray()
            val envelope = result.receiver.sendEnvelope(envelopeId, plaintext)
            val payloadLength = envelope.size - 78
            val invalidIds = listOf(
                nilUuid,
                envelopeId.uppercase(),
                envelopeId.replace("-", ""),
                "00000000-0000-4000-8000-00000000000g",
            )
            for (invalidId in invalidIds) {
                val sendFailure = failureOf {
                    result.receiver.sendEnvelope(invalidId, "rejected".encodeToByteArray())
                }
                assertTrue("malformed send ID must reject, got $sendFailure", sendFailure is TrustedPairJoinException)
                val decryptFailure = failureOf { joined.decryptEnvelope(invalidId, envelope) }
                assertTrue("malformed decrypt ID must reject, got $decryptFailure", decryptFailure is TrustedPairJoinException)
            }
            for ((label, invalidPlaintext) in listOf(
                "empty plaintext" to ByteArray(0),
                "oversized plaintext" to ByteArray(16 * 1024 + 1),
            )) {
                val failure = failureOf { result.receiver.sendEnvelope(envelopeId, invalidPlaintext) }
                assertTrue("$label must reject, got $failure", failure is TrustedPairJoinException)
            }
            for ((label, invalidEnvelope) in listOf(
                "empty envelope" to ByteArray(0),
                "oversized envelope" to ByteArray(64 * 1024 + 1),
            )) {
                val failure = failureOf { joined.decryptEnvelope(envelopeId, invalidEnvelope) }
                assertTrue("$label must reject, got $failure", failure is TrustedPairJoinException)
            }

            val malformed = listOf(
                "wrong expected ID" to envelope.copyOf(),
                "wrong room" to envelope.copyOf().also {
                    wrongRoomId.replace("-", "").hexToByteArray().copyInto(it, destinationOffset = 1)
                },
                "wrong group" to envelope.copyOf().also {
                    wrongGroupId.replace("-", "").hexToByteArray().copyInto(it, destinationOffset = 17)
                },
                "wrong epoch" to envelope.copyOf().also {
                    ByteBuffer.wrap(it).putLong(33, epoch.toLong() + 1)
                },
                "wrong sender" to envelope.copyOf().also {
                    peerDevice.replace("-", "").hexToByteArray().copyInto(it, destinationOffset = 41)
                },
                "wrong client id" to envelope.copyOf().also {
                    clientMessageTwo.replace("-", "").hexToByteArray().copyInto(it, destinationOffset = 57)
                },
                "wrong version" to envelope.copyOf().also { it[0] = 2 },
                "wrong content type" to envelope.copyOf().also { it[73] = 2 },
                "zero declared length" to envelope.copyOf().also { ByteBuffer.wrap(it).putInt(74, 0) },
                "short declared length" to envelope.copyOf().also {
                    ByteBuffer.wrap(it).putInt(74, payloadLength - 1)
                },
                "long declared length" to envelope.copyOf().also {
                    ByteBuffer.wrap(it).putInt(74, payloadLength + 1)
                },
                "oversized declared length" to envelope.copyOf().also {
                    ByteBuffer.wrap(it).putInt(74, 64 * 1024)
                },
                "truncated payload" to envelope.copyOf(envelope.size - 1),
                "trailing byte" to envelope + byteArrayOf(0),
                "header only" to envelope.copyOf(78),
                "tampered payload" to envelope.copyOf().also {
                    it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte()
                },
            )
            for ((label, candidate) in malformed) {
                val expectedId = if (label == "wrong expected ID") clientMessageTwo else envelopeId
                val failure = failureOf { joined.decryptEnvelope(expectedId, candidate) }
                assertTrue("$label must reject, got $failure", failure is TrustedPairJoinException)
            }
            assertArrayEquals(plaintext, joined.decryptEnvelope(envelopeId, envelope))
            assertTrue(failureOf { joined.decryptEnvelope(envelopeId, envelope) } is TrustedPairJoinException)

            val legacyFresh = issueFreshPackage()
            handlers[takePath] = { takeResponse(legacyFresh) }
            val legacy = initiation().initiate(roomId, peerDevice, groupId)
            legacyInitiated = legacy
            val legacyJoined = peerJoinManager().join(
                peerDeviceId = ownDevice,
                groupId = groupId,
                ref = legacyFresh.ref,
                welcome = legacy.welcome,
                ratchetTree = legacy.ratchetTree,
            )
            legacyPeer = legacyJoined
            val legacyPlaintext = "legacy raw send remains healthy".encodeToByteArray()
            val legacySendEnvelope = failureOf {
                legacy.receiver.sendEnvelope(envelopeId, legacyPlaintext)
            }
            assertTrue("legacy sendEnvelope must reject", legacySendEnvelope is TrustedPairJoinException)
            val legacyDecryptEnvelope = failureOf {
                legacyJoined.decryptEnvelope(envelopeId, envelope)
            }
            assertTrue("legacy decryptEnvelope must reject", legacyDecryptEnvelope is TrustedPairJoinException)
            val legacyRaw = legacy.receiver.send(aad, legacyPlaintext)
            assertArrayEquals(legacyPlaintext, legacyJoined.decrypt(aad, legacyRaw))
            val legacyReplyPlaintext = "legacy raw reply".encodeToByteArray()
            val legacyReply = legacyJoined.send(aad, legacyReplyPlaintext)
            assertArrayEquals(legacyReplyPlaintext, legacy.receiver.decrypt(aad, legacyReply))
            assertEquals(2, recorded.size)
        } finally {
            legacyPeer?.close()
            legacyInitiated?.close()
            peerReceiver?.close()
            initiated?.close()
        }
    }

    @Test fun boundJoinRejectsWrongRoomAndGroupWithFreshPackageTombstones() = runBlocking {
        val cases = listOf(
            "wrong room" to Pair(wrongRoomId, groupId),
            "wrong group" to Pair(roomId, wrongGroupId),
        )
        for ((label, joinIds) in cases) {
            val fresh = issueFreshPackage()
            handlers[takePath] = { takeResponse(fresh) }
            val initiated = initiation().initiateRoomBound(roomId, peerDevice, groupId)
            try {
                assertPending(fresh)
                val (joinRoomId, joinGroupId) = joinIds
                val rejection = failureOf {
                    peerJoinManager().joinRoomBound(
                        roomId = joinRoomId,
                        peerDeviceId = ownDevice,
                        groupId = joinGroupId,
                        ref = fresh.ref,
                        welcome = initiated.welcome,
                        ratchetTree = initiated.ratchetTree,
                    )
                }
                assertTrue("$label must be rejected, got $rejection", rejection is TrustedPairJoinException)
                assertTombstoned(fresh)
                val retry = failureOf {
                    peerJoinManager().joinRoomBound(
                        roomId = roomId,
                        peerDeviceId = ownDevice,
                        groupId = groupId,
                        ref = fresh.ref,
                        welcome = initiated.welcome,
                        ratchetTree = initiated.ratchetTree,
                    )
                }
                assertTrue("$label tombstone must block retry, got $retry", retry is TrustedPairJoinException)
            } finally {
                initiated.close()
            }
        }
    }

    @Test fun legacyAndRoomBoundWelcomesCannotCrossJoinAndLeaveTombstones() = runBlocking {
        val legacyFresh = issueFreshPackage()
        handlers[takePath] = { takeResponse(legacyFresh) }
        val legacy = initiation().initiate(roomId, peerDevice, groupId)
        try {
            val legacyContext = failureOf { legacy.receiver.roomBoundContext() }
            assertTrue("legacy receiver must reject bound context", legacyContext is TrustedPairJoinException)
            assertPending(legacyFresh)
            val rejection = failureOf {
                peerJoinManager().joinRoomBound(
                    roomId = roomId,
                    peerDeviceId = ownDevice,
                    groupId = groupId,
                    ref = legacyFresh.ref,
                    welcome = legacy.welcome,
                    ratchetTree = legacy.ratchetTree,
                )
            }
            assertTrue("legacy Welcome must not join bound", rejection is TrustedPairJoinException)
            assertTombstoned(legacyFresh)
            val retry = failureOf {
                peerJoinManager().joinRoomBound(
                    roomId = roomId,
                    peerDeviceId = ownDevice,
                    groupId = groupId,
                    ref = legacyFresh.ref,
                    welcome = legacy.welcome,
                    ratchetTree = legacy.ratchetTree,
                )
            }
            assertTrue("legacy Welcome tombstone must block retry", retry is TrustedPairJoinException)
        } finally {
            legacy.close()
        }

        val boundFresh = issueFreshPackage()
        handlers[takePath] = { takeResponse(boundFresh) }
        val bound = initiation().initiateRoomBound(roomId, peerDevice, groupId)
        try {
            assertPending(boundFresh)
            val rejection = failureOf {
                peerJoinManager().join(
                    peerDeviceId = ownDevice,
                    groupId = groupId,
                    ref = boundFresh.ref,
                    welcome = bound.welcome,
                    ratchetTree = bound.ratchetTree,
                )
            }
            assertTrue("bound Welcome must not join legacy", rejection is TrustedPairJoinException)
            assertTombstoned(boundFresh)
            val retry = failureOf {
                peerJoinManager().joinRoomBound(
                    roomId = roomId,
                    peerDeviceId = ownDevice,
                    groupId = groupId,
                    ref = boundFresh.ref,
                    welcome = bound.welcome,
                    ratchetTree = bound.ratchetTree,
                )
            }
            assertTrue("bound Welcome tombstone must block retry", retry is TrustedPairJoinException)
        } finally {
            bound.close()
        }
    }

    @Test fun initiateRoomBoundRejectsNilAndNoncanonicalIdsBeforeHttp() = runBlocking {
        val invalidInputs = listOf(
            "nil room" to Triple(nilUuid, peerDevice, groupId),
            "uppercase room" to Triple(roomId.uppercase(), peerDevice, groupId),
            "compact room" to Triple(roomId.replace("-", ""), peerDevice, groupId),
            "nil group" to Triple(roomId, peerDevice, nilUuid),
            "uppercase group" to Triple(roomId, peerDevice, groupId.uppercase()),
            "compact group" to Triple(roomId, peerDevice, groupId.replace("-", "")),
            "nil peer device" to Triple(roomId, nilUuid, groupId),
            // Fixture device IDs contain only digits; use a genuinely uppercase UUID.
            "uppercase peer device" to Triple(roomId, thirdDevice.uppercase(), groupId),
            "compact peer device" to Triple(roomId, peerDevice.replace("-", ""), groupId),
        )
        for ((label, input) in invalidInputs) {
            val fresh = issueFreshPackage()
            handlers[takePath] = { takeResponse(fresh) }
            val (badRoomId, badPeerDeviceId, badGroupId) = input
            val failure = failureOf {
                initiation().initiateRoomBound(badRoomId, badPeerDeviceId, badGroupId)
            }
            assertTrue(
                "$label must fail before HTTP with IllegalArgumentException, got $failure",
                failure is IllegalArgumentException,
            )
            assertTrue("$label must not issue HTTP", recorded.isEmpty())
            assertPending(fresh)
        }
    }

    @Test fun joinRoomBoundRejectsNilAndNoncanonicalIdsBeforeJournalOrNetwork() = runBlocking {
        val invalidInputs = listOf(
            "nil room" to Triple(nilUuid, ownDevice, groupId),
            "uppercase room" to Triple(roomId.uppercase(), ownDevice, groupId),
            "compact room" to Triple(roomId.replace("-", ""), ownDevice, groupId),
            "nil group" to Triple(roomId, ownDevice, nilUuid),
            "uppercase group" to Triple(roomId, ownDevice, groupId.uppercase()),
            "compact group" to Triple(roomId, ownDevice, groupId.replace("-", "")),
            "nil peer device" to Triple(roomId, nilUuid, groupId),
            // Fixture device IDs contain only digits; use a genuinely uppercase UUID.
            "uppercase peer device" to Triple(roomId, thirdDevice.uppercase(), groupId),
            "compact peer device" to Triple(roomId, ownDevice.replace("-", ""), groupId),
        )
        for ((label, input) in invalidInputs) {
            val fresh = issueFreshPackage()
            handlers[takePath] = { takeResponse(fresh) }
            val initiated = initiation().initiateRoomBound(roomId, peerDevice, groupId)
            try {
                val requestsBeforeJoin = recorded.size
                val (badRoomId, badPeerDeviceId, badGroupId) = input
                val failure = failureOf {
                    peerJoinManager().joinRoomBound(
                        roomId = badRoomId,
                        peerDeviceId = badPeerDeviceId,
                        groupId = badGroupId,
                        ref = fresh.ref,
                        welcome = initiated.welcome,
                        ratchetTree = initiated.ratchetTree,
                    )
                }
                assertTrue(
                    "$label must fail before journal/network with IllegalArgumentException, got $failure",
                    failure is IllegalArgumentException,
                )
                assertEquals("$label must not issue network", requestsBeforeJoin, recorded.size)
                assertPending(fresh)
            } finally {
                initiated.close()
            }
        }
    }

    private data class FreshIssuedPackage(
        val wireHex: String,
        val ref: String,
        val digest: String,
        val trustVersion: String,
        val notBefore: String,
        val notAfter: String,
    )

    private suspend fun issueFreshPackage(): FreshIssuedPackage {
        val issued = peerIssuance().issue()
        val wire = issued.wire.copyOf()
        val wireHex = wire.toHexString()
        val metadata = Json.parseToJsonElement(
            peerOwnTrust().keyPackageMetadata(peerSession, peerDevice, wireHex),
        ).jsonObject
        val ref = metadata.text("ref")
        assertEquals(issued.ref, ref)
        return FreshIssuedPackage(
            wireHex = wireHex,
            ref = ref,
            digest = DeviceIdentityCrypto.sha256Hex(wire),
            trustVersion = metadata.text("trust_version"),
            notBefore = metadata.text("not_before"),
            notAfter = metadata.text("not_after"),
        )
    }

    private fun takeResponse(pkg: FreshIssuedPackage): MockResponse {
        val fields = linkedMapOf(
            "room_id" to roomId,
            "user_id" to peerAccount,
            "device_id" to peerDevice,
            "reference" to pkg.ref,
            "wire" to pkg.wireHex,
            "wire_digest" to pkg.digest,
            "trust_version" to pkg.trustVersion,
            "not_before" to pkg.notBefore,
            "not_after" to pkg.notAfter,
        )
        val body = fields.entries.joinToString(",", "{", "}") { (name, value) ->
            "\"$name\":\"$value\""
        }
        return MockResponse.Builder().code(200).body(body).build()
    }

    private fun canonicalAad(
        epoch: ULong,
        senderDeviceId: String,
        clientMessageId: String,
        room: String = roomId,
        group: String = groupId,
    ): ByteArray {
        val roomBytes = room.replace("-", "").hexToByteArray()
        val groupBytes = group.replace("-", "").hexToByteArray()
        val senderBytes = senderDeviceId.replace("-", "").hexToByteArray()
        val clientBytes = clientMessageId.replace("-", "").hexToByteArray()
        require(roomBytes.size == 16 && groupBytes.size == 16 &&
            senderBytes.size == 16 && clientBytes.size == 16)
        val aad = ByteArray(74)
        aad[0] = 1
        roomBytes.copyInto(aad, 1)
        groupBytes.copyInto(aad, 17)
        for (index in 0 until 8) {
            aad[33 + index] = (epoch shr (8 * (7 - index))).toByte()
        }
        senderBytes.copyInto(aad, 41)
        clientBytes.copyInto(aad, 57)
        aad[73] = 1
        return aad
    }

    private fun assertRoomBoundContext(
        context: TrustedPairRoomBoundContext,
        expectedSelfDeviceId: String,
    ) {
        assertEquals(roomId, context.roomId)
        assertEquals(groupId, context.groupId)
        assertEquals(expectedSelfDeviceId, context.selfDeviceId)
    }

    private suspend fun assertPending(pkg: FreshIssuedPackage) {
        val pending = peerJournal().readPendingWire(pkg.ref, pkg.trustVersion.toLong())
        assertNotNull("expected pending key package ${pkg.ref}", pending)
        pending?.fill(0)
    }

    private suspend fun assertTombstoned(pkg: FreshIssuedPackage) {
        assertNull(
            "expected consumed tombstone for ${pkg.ref}",
            peerJournal().readPendingWire(pkg.ref, pkg.trustVersion.toLong()),
        )
    }

    private suspend fun failureOf(block: suspend () -> Any?): Throwable {
        val result = try {
            block()
        } catch (e: Throwable) {
            return e
        }
        if (result is TrustedPairInitiationResult) result.close()
        if (result is TrustedPairReceiver) result.close()
        throw AssertionError("expected rejection")
    }

    private fun takeResponse(overrides: Map<String, String> = emptyMap()): MockResponse {
        val fields = linkedMapOf(
            "room_id" to roomId,
            "user_id" to peerAccount,
            "device_id" to peerDevice,
            "reference" to issuedRef,
            "wire" to issuedWireHex,
            "wire_digest" to issuedDigest,
            "trust_version" to issuedTrustVersion,
            "not_before" to issuedNotBefore,
            "not_after" to issuedNotAfter,
        )
        fields.putAll(overrides)
        val body = fields.entries.joinToString(",", "{", "}") { (name, value) ->
            "\"$name\":\"$value\""
        }
        return MockResponse.Builder().code(200).body(body).build()
    }

    private fun tokenPair(n: Int) = MockResponse.Builder()
        .code(200)
        .addHeader("Date", DateTimeFormatter.RFC_1123_DATE_TIME.format(serverNow.atOffset(ZoneOffset.UTC)))
        .body(
            """{"user_id":"$account","token_type":"Bearer","access_token":"access-$n","refresh_token":"refresh-$n",""" +
                """"access_expires_at":"${serverNow.plusSeconds(15 * 60)}","refresh_expires_at":"2027-01-22T12:00:00Z"}""",
        )
        .build()

    private fun userResponse() = MockResponse.Builder()
        .code(200)
        .body("""{"user_id":"$account","email":"alice@example.org","username":"alice"}""")
        .build()

    private fun errorResponse(status: Int, code: String, message: String) = MockResponse.Builder()
        .code(status)
        .body("""{"error":{"code":"$code","message":"$message"}}""")
        .build()
}

private class TestSessionStore : SessionStore {
    @Volatile
    var session: StoredSession? = null

    @Volatile
    var onClear: (() -> Unit)? = null

    override suspend fun load(): StoredSession? = session

    override suspend fun save(session: StoredSession) {
        this.session = session
    }

    override suspend fun clear() {
        session = null
        onClear?.invoke()
    }
}
