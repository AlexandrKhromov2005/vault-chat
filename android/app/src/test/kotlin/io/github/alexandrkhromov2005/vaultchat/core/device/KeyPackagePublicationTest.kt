package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.*
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionStore
import io.github.alexandrkhromov2005.vaultchat.core.session.StoredSession
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Collections
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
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
class KeyPackagePublicationTest {
    private val dir = Files.createTempDirectory("vault-key-package-publication").toFile()
    private val vector = Json.parseToJsonElement(File(requireNotNull(System.getProperty("vault.trust.vector"))).readText()).jsonObject
    private fun JsonObject.text(name: String) = getValue(name).jsonPrimitive.content
    private val account = vector.text("user_id")
    private val device = vector.text("old_device_id")
    private val entry = vector.getValue("add_list").jsonObject.getValue("entries").jsonArray.first().jsonObject
    private fun state(version: Int = 1, revoked: Boolean = false): String =
        """{"user_id":"$account","version":$version,"entries":[${JsonObject(entry + ("revoked" to JsonPrimitive(revoked)))}],"challenge_tombstones":[]}"""

    private val identityCipher = SyntheticJceCipher()
    private val trustCipher = SyntheticJceCipher()
    private val wrappingCipher = SyntheticJceCipher()
    private val serverNow = Instant.parse("2026-10-27T12:00:00Z")
    private var deviceNow = serverNow.toEpochMilli()
    private var deviceElapsed = 1_000_000L
    private val mockServer = MockWebServer()
    private val recorded = Collections.synchronizedList(mutableListOf<RecordedRequest>())
    private val handlers = mutableMapOf<String, (RecordedRequest) -> MockResponse>()
    private val refreshes = AtomicInteger()
    private val sessionStore = PublicationSessionStore()
    private lateinit var serverText: String
    private lateinit var sessions: SessionManager
    private lateinit var session: SessionState.SignedIn
    private lateinit var checkSession: () -> Unit
    private lateinit var ref: String
    private lateinit var wireHex: String
    private lateinit var digest: String
    private lateinit var publishPath: String

    private fun identity() = EncryptedFileDeviceIdentityStore(
        File(dir, "identity"), serverText, account, identityCipher,
        random = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                vector.text("old_signing_key").hexToByteArray().copyInto(bytes)
            }
        },
        newDeviceId = { device },
    )

    private fun trustStore() = TrustStore(File(dir, "trust"), serverText, account, account, trustCipher, checkSession)

    private fun trust() = DeviceTrustManager(
        trustStore(),
        object : DeviceTrustApi {
            override fun isCurrentSession(session: SessionState.SignedIn) =
                session === this@KeyPackagePublicationTest.session &&
                    sessions.state.value === this@KeyPackagePublicationTest.session

            override suspend fun get(session: SessionState.SignedIn, userId: String): DeviceTrustDto =
                error("unexpected network")

            override suspend fun publish(
                session: SessionState.SignedIn,
                request: DeviceTrustPublishRequest,
            ): DeviceTrustDto = error("unexpected network")
        },
        NativeTrust, IdentityTrustSigner(identity()), serverText, account,
    )

    private fun journal(deviceId: String = device) = KeyPackageJournal(
        File(dir, "journal"), KeyPackageJournalStorage.scopeId(serverText, account, deviceId), checkSession, Dispatchers.IO,
    )

    private fun wrapper(deviceId: String = device, db: File = journal(deviceId).databaseFile) =
        KeyPackageWrappingKeyStore(
            File(dir, "wrapping"), KeyPackageJournalStorage.scopeId(serverText, account, deviceId),
            db, wrappingCipher, checkSession,
        )

    private fun issuance() = KeyPackageIssuanceManager(
        serverText, account, account, session, identity(), trust(),
        { id -> journal(id) }, { id, db -> wrapper(id, db) }, checkSession,
    )

    private fun publication() = KeyPackagePublicationManager(
        server = serverText,
        accountId = account,
        subjectUserId = account,
        capturedSession = session,
        sessions = sessions,
        identityStore = identity(),
        trust = trust(),
        journalForDevice = { id -> journal(id) },
        checkSession = this.checkSession,
    )

    @Before fun setUp() {
        runBlocking {
            mockServer.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    recorded += request
                    val handler = handlers[request.url.encodedPath] ?: return error(404, "not_found", "not found")
                    return handler(request)
                }
            }
            mockServer.start()
            val address = ServerAddress.parse("http://127.0.0.1:${mockServer.port}", allowLocalCleartext = true)
            serverText = address.toString()
            val http = OkHttpClient.Builder().callTimeout(5, TimeUnit.SECONDS).build()
            sessions = SessionManager(
                sessionStore, Gateway(http), allowLocalCleartext = true,
                now = { deviceNow }, elapsed = { deviceElapsed },
            )
            sessionStore.session = StoredSession(serverText, account, "alice", "refresh-0")
            sessions.restore()
            session = sessions.state.value as SessionState.SignedIn
            assertEquals(account, session.userId)
            checkSession = {
                if (sessions.state.value !== session) throw DeviceIdentityUnauthenticatedException()
            }
            val store = identity()
            val local = store.create()
            store.markRegistered(local.deviceId, local.publicKey, "2026-12-18T12:00:00Z")
            trust().bootstrap(session, state())
            val issued = issuance().issue()
            ref = issued.ref
            wireHex = issued.wire.toHexString()
            digest = DeviceIdentityCrypto.sha256Hex(issued.wire)
            publishPath = "/api/v1/devices/$device/key-packages/$ref"
            handlers["/api/v1/auth/refresh"] = { tokenPair(refreshes.incrementAndGet()) }
            handlers["/api/v1/auth/logout"] = { MockResponse.Builder().code(204).build() }
            handlers[publishPath] = { error(500, "not_configured", "publish response not configured") }
        }
    }

    @After fun cleanup() {
        mockServer.close()
        dir.deleteRecursively()
    }

    @Test fun publishesWireAndMetadataThenAcceptsIdenticalRetry() = runBlocking {
        handlers[publishPath] = { request -> exactPublishResponse(request) }

        publication().publishPending(ref)
        publication().publishPending(ref)

        val publishes = recorded.filter { it.url.encodedPath == publishPath }
        assertEquals(2, publishes.size)
        val first = publishes[0]
        val second = publishes[1]
        for (request in listOf(first, second)) {
            assertEquals("PUT", request.method)
            assertEquals(publishPath, request.url.encodedPath)
            assertEquals("Bearer access-1", request.headers["Authorization"])
            val body = request.json()
            assertEquals(setOf("wire", "trust_version", "not_before", "not_after"), body.keys)
            assertFalse(body.containsKey("sealed"))
            assertFalse(body.containsKey("key"))
            assertFalse(body.containsKey("wrapping_key"))
            assertFalse(body.containsKey("private_key"))
            assertEquals(wireHex, body.getValue("wire").jsonPrimitive.content)
            assertEquals("1", body.getValue("trust_version").jsonPrimitive.content)
            assertEquals(digest, DeviceIdentityCrypto.sha256Hex(body.getValue("wire").jsonPrimitive.content.hexToByteArray()))
        }
        assertEquals(first.bodyText(), second.bodyText())
        assertEquals(1, recorded.count { it.url.encodedPath == "/api/v1/auth/refresh" })
    }

    @Test fun rejectsMismatchedResponseDigestDeviceReferenceOrTrustVersion() = runBlocking {
        val mismatches = listOf(
            mapOf("wire_digest" to "0".repeat(64)),
            mapOf("device_id" to "00000000-0000-0000-0001-000000000000"),
            mapOf("reference" to "f".repeat(64)),
            mapOf("trust_version" to "2"),
            mapOf("published_at" to "0"),
            mapOf("published_at" to "253402300800"),
        )
        for (mismatch in mismatches) {
            handlers[publishPath] = { request -> exactPublishResponse(request, mismatch) }
            val failure = runCatching { publication().publishPending(ref) }.exceptionOrNull()
            assertTrue("expected conflict for $mismatch, got $failure", failure is DeviceTrustConflictException)
        }
        assertEquals(mismatches.size, recorded.count { it.url.encodedPath == publishPath })
        journal().readPendingWire(ref, 1)!!.fill(0)
    }

    @Test fun rejectsConsumedJournalBeforeAnyRequest() = runBlocking {
        val sealed = journal().takeForWelcome(ref, 1)
        sealed.fill(0)
        assertNull(journal().readPendingWire(ref, 1))

        val failure = runCatching { publication().publishPending(ref) }.exceptionOrNull()

        assertTrue("expected conflict, got $failure", failure is DeviceTrustConflictException)
        assertTrue(recorded.isEmpty())
    }

    @Test fun rejectsTrustChangedDuringTokenRefreshBeforePublishRequest() = runBlocking {
        handlers["/api/v1/auth/refresh"] = {
            runBlocking {
                val store = trustStore()
                val current = store.load()
                store.compareAndWrite(
                    current,
                    DeviceTrustSnapshot(DeviceTrustAccepted(state(2), 2uL), null),
                )
            }
            tokenPair(refreshes.incrementAndGet())
        }
        handlers[publishPath] = { request -> exactPublishResponse(request) }

        val failure = runCatching { publication().publishPending(ref) }.exceptionOrNull()

        assertTrue("expected conflict, got $failure", failure is DeviceTrustConflictException)
        assertTrue(recorded.none { it.url.encodedPath == publishPath })
        assertEquals(1, recorded.count { it.url.encodedPath == "/api/v1/auth/refresh" })
    }

    @Test fun rejectsSessionChangedBeforeRequest() = runBlocking {
        sessions.logout()
        assertTrue(sessions.state.value is SessionState.SignedOut)

        val failure = runCatching { publication().publishPending(ref) }.exceptionOrNull()

        assertTrue("expected unauthenticated, got $failure", failure is DeviceIdentityUnauthenticatedException)
        assertTrue(recorded.none { it.url.encodedPath == publishPath })
    }

    @Test fun unauthorizedRetryRechecksPendingJournalBeforeSecondRequest() = runBlocking {
        var publishAttempts = 0
        handlers[publishPath] = { request ->
            publishAttempts++
            if (publishAttempts == 1) {
                runBlocking {
                    val sealed = journal().takeForWelcome(ref, 1)
                    sealed.fill(0)
                }
                error(401, "unauthenticated", "access token rejected")
            } else {
                exactPublishResponse(request)
            }
        }

        val failure = runCatching { publication().publishPending(ref) }.exceptionOrNull()

        assertTrue("expected conflict, got $failure", failure is DeviceTrustConflictException)
        assertEquals(1, publishAttempts)
        assertEquals(1, recorded.count { it.url.encodedPath == publishPath })
        assertEquals(2, recorded.count { it.url.encodedPath == "/api/v1/auth/refresh" })
        assertNull(journal().readPendingWire(ref, 1))
    }

    @Test fun unauthorizedRetryUsesRenewedTokenForExactPendingWire() = runBlocking {
        var attempts = 0
        handlers[publishPath] = { request ->
            if (++attempts == 1) error(401, "unauthenticated", "access token rejected")
            else exactPublishResponse(request)
        }
        publication().publishPending(ref)
        val publishes = recorded.filter { it.url.encodedPath == publishPath }
        assertEquals(2, publishes.size)
        assertEquals("Bearer access-1", publishes[0].headers["Authorization"])
        assertEquals("Bearer access-2", publishes[1].headers["Authorization"])
        assertEquals(publishes[0].bodyText(), publishes[1].bodyText())
        journal().readPendingWire(ref, 1)!!.fill(0)
    }

    private fun RecordedRequest.bodyText(): String = requireNotNull(body).utf8()

    private fun RecordedRequest.json(): JsonObject = Json.parseToJsonElement(bodyText()).jsonObject

    private fun exactPublishResponse(
        request: RecordedRequest,
        overrides: Map<String, String> = emptyMap(),
    ): MockResponse {
        val body = request.json()
        val fields = linkedMapOf(
            "device_id" to device,
            "reference" to ref,
            "wire_digest" to digest,
            "trust_version" to body.getValue("trust_version").jsonPrimitive.content,
            "not_before" to body.getValue("not_before").jsonPrimitive.content,
            "not_after" to body.getValue("not_after").jsonPrimitive.content,
            "published_at" to "1761566400",
        )
        fields.putAll(overrides)
        val payload = buildJsonObject {
            for ((name, value) in fields) put(name, value)
        }
        return MockResponse.Builder().code(200).body(payload.toString()).build()
    }

    private fun tokenPair(n: Int) = MockResponse.Builder()
        .code(200)
        .addHeader("Date", DateTimeFormatter.RFC_1123_DATE_TIME.format(serverNow.atOffset(ZoneOffset.UTC)))
        .body(
            """{"user_id":"$account","token_type":"Bearer","access_token":"access-$n","refresh_token":"refresh-$n",""" +
                """"access_expires_at":"${serverNow.plusSeconds(15 * 60)}","refresh_expires_at":"2026-11-26T12:00:00Z"}""",
        )
        .build()

    private fun error(status: Int, code: String, message: String) = MockResponse.Builder()
        .code(status)
        .body("""{"error":{"code":"$code","message":"$message"}}""")
        .build()
}

private class PublicationSessionStore : SessionStore {
    @Volatile
    var session: StoredSession? = null

    override suspend fun load(): StoredSession? = session

    override suspend fun save(session: StoredSession) {
        this.session = session
    }

    override suspend fun clear() {
        session = null
    }
}
