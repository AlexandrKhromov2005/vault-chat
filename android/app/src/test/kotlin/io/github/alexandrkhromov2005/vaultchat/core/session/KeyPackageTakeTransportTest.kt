package io.github.alexandrkhromov2005.vaultchat.core.session

import io.github.alexandrkhromov2005.vaultchat.core.net.*
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import mockwebserver3.SocketEffect
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class KeyPackageTakeTransportTest {
    private val server = MockWebServer()
    private val store = TestSessionStore()
    private val recorded: MutableList<RecordedRequest> = Collections.synchronizedList(mutableListOf())
    private val handlers = mutableMapOf<String, (RecordedRequest) -> MockResponse>()
    private val refreshes = AtomicInteger()

    private val serverNow = Instant.parse("2026-12-23T12:00:00Z")
    private var deviceNow = serverNow.toEpochMilli()
    private var deviceElapsed = 1_000_000L
    private lateinit var address: ServerAddress
    private lateinit var manager: SessionManager

    private val takePath = "/api/v1/rooms/$ROOM_ID/key-packages/take"
    private val takeRequest = TakeKeyPackageRequest(PEER_DEVICE_ID, PEER_TRUST_VERSION)
    private val expectedTake = KeyPackageTakeDto(
        roomId = ROOM_ID,
        userId = PEER_USER_ID,
        deviceId = PEER_DEVICE_ID,
        reference = REFERENCE,
        wire = WIRE,
        wireDigest = WIRE_DIGEST,
        trustVersion = PEER_TRUST_VERSION,
        notBefore = NOT_BEFORE,
        notAfter = NOT_AFTER,
    )

    @Before
    fun setUp() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                recorded += request
                val path = request.url.encodedPath
                val handler = handlers[path] ?: return error(404, "not_found", "not found")
                return handler(request)
            }
        }
        server.start()
        address = ServerAddress.parse("http://127.0.0.1:${server.port}", allowLocalCleartext = true)
        val http = OkHttpClient.Builder().callTimeout(5, TimeUnit.SECONDS).build()
        manager = SessionManager(
            store,
            Gateway(http),
            allowLocalCleartext = true,
            now = { deviceNow },
            elapsed = { deviceElapsed },
        )
        handlers["/api/v1/auth/login"] = { tokenPair(0) }
        handlers["/api/v1/auth/me"] = { user() }
        handlers["/api/v1/auth/refresh"] = { tokenPair(refreshes.incrementAndGet()) }
        handlers["/api/v1/auth/logout"] = { MockResponse.Builder().code(204).build() }
        handlers[takePath] = { takeResponse() }
    }

    @After
    fun tearDown() {
        server.close()
    }

    @Test
    fun authorizedOncePostsTheExactTakeRequestAndReturnsAValidDto() = runBlocking {
        val session = signIn()

        val result = authorizedTake(session)

        assertEquals(expectedTake, result.body)
        assertEquals(listOf(takePath), recorded.map { it.url.encodedPath })
        assertEquals(1, recorded.count { it.url.encodedPath == takePath })
        assertEquals(0, refreshes.get())
        val request = recorded.single()
        assertEquals("POST", request.method)
        assertEquals(takePath, request.url.encodedPath)
        assertEquals("Bearer access-0", request.headers["Authorization"])
        assertEquals(
            """{"peer_device_id":"$PEER_DEVICE_ID","peer_trust_version":"$PEER_TRUST_VERSION"}""",
            request.body?.utf8(),
        )
    }

    @Test
    fun a401AfterTheTakeIsReceivedNeverRefreshesOrRetries() = runBlocking {
        val session = signIn()
        handlers[takePath] = { error(401, "unauthenticated", "access token rejected") }

        val failure = failure { authorizedTake(session) }

        assertEquals(401, failure.status)
        assertEquals("unauthenticated", failure.code)
        assertEquals(listOf(takePath), recorded.map { it.url.encodedPath })
        assertEquals(1, recorded.count { it.url.encodedPath == takePath })
        assertEquals(0, recorded.count { it.url.encodedPath == "/api/v1/auth/refresh" })
        assertEquals(0, refreshes.get())
        assertEquals("Bearer access-0", recorded.single().headers["Authorization"])
    }

    @Test
    fun a429WithRetryAfterZeroIsNeverRetried() = runBlocking {
        assertErrorNotRetried(429, "rate_limited", "too many requests")
    }

    @Test
    fun a503WithRetryAfterZeroIsNeverRetried() = runBlocking {
        assertErrorNotRetried(503, "unavailable", "take unavailable")
    }

    @Test
    fun a307ToTheSamePathIsNeverFollowedOrRetried() = runBlocking {
        val session = signIn()
        handlers[takePath] = {
            MockResponse.Builder()
                .code(307)
                .addHeader("Location", takePath)
                .build()
        }

        val failure = failure { authorizedTake(session) }

        assertEquals(307, failure.status)
        assertEquals(listOf(takePath), recorded.map { it.url.encodedPath })
        assertEquals(1, recorded.count { it.url.encodedPath == takePath })
        assertEquals(0, refreshes.get())
    }

    @Test
    fun a307ToAnotherServerIsNeverFollowedOrRetried() = runBlocking {
        val other = MockWebServer()
        other.start()
        try {
            val session = signIn()
            handlers[takePath] = {
                MockResponse.Builder()
                    .code(307)
                    .addHeader("Location", other.url("/redirected").toString())
                    .build()
            }

            val failure = failure { authorizedTake(session) }

            assertEquals(307, failure.status)
            assertEquals(0, other.requestCount)
            assertEquals(listOf(takePath), recorded.map { it.url.encodedPath })
            assertEquals(1, recorded.count { it.url.encodedPath == takePath })
            assertEquals(0, refreshes.get())
        } finally {
            other.close()
        }
    }

    @Test
    fun aConnectionDropAfterTheTakeIsReceivedIsNeverRetried() = runBlocking {
        val session = signIn()
        handlers[takePath] = {
            MockResponse.Builder().onResponseStart(SocketEffect.ShutdownConnection).build()
        }

        val failure = failure { authorizedTake(session) }

        assertEquals(0, failure.status)
        assertEquals(ApiException.NETWORK, failure.code)
        assertEquals(listOf(takePath), recorded.map { it.url.encodedPath })
        assertEquals(1, recorded.count { it.url.encodedPath == takePath })
        assertEquals(0, refreshes.get())
        assertEquals("Bearer access-0", recorded.single().headers["Authorization"])
    }

    @Test
    fun aTakeResponseLargerThan48KiBIsRejected() = runBlocking {
        val session = signIn()
        val body = takeBody(padding = 48 * 1024)
        assertTrue(body.length > 48 * 1024)
        handlers[takePath] = { MockResponse.Builder().code(200).body(body).build() }

        val failure = failure { authorizedTake(session) }

        assertEquals(0, failure.status)
        assertEquals(ApiException.INVALID_RESPONSE, failure.code)
        assertTrue("cause was ${failure.cause}", failure.cause is ResponseTooLargeException)
        assertEquals(listOf(takePath), recorded.map { it.url.encodedPath })
        assertEquals(1, recorded.count { it.url.encodedPath == takePath })
        assertEquals(0, refreshes.get())
    }

    @Test
    fun aDelayedTakeResponseAfterLogoutIsDiscarded() = runBlocking {
        val session = signIn()
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        handlers[takePath] = {
            started.countDown()
            release.await(5, TimeUnit.SECONDS)
            takeResponse()
        }
        val cleared = CountDownLatch(1)
        store.onClear = { cleared.countDown() }
        val attempt = async(Dispatchers.IO) { runCatching { authorizedTake(session) } }

        assertTrue(started.await(5, TimeUnit.SECONDS))
        val logout = async(Dispatchers.IO, start = CoroutineStart.UNDISPATCHED) { manager.logout() }
        assertTrue(cleared.await(5, TimeUnit.SECONDS))
        assertEquals(SessionState.SignedOut(SessionState.Reason.LOGOUT), manager.state.value)

        release.countDown()
        val result = attempt.await()
        logout.await()

        val failure = result.exceptionOrNull()
        assertTrue("expected ApiException, got $failure", failure is ApiException)
        assertEquals(401, (failure as ApiException).status)
        assertEquals("unauthenticated", failure.code)
        assertEquals(SessionState.SignedOut(SessionState.Reason.LOGOUT), manager.state.value)
        assertNull(store.session)
        assertEquals(listOf(takePath, "/api/v1/auth/logout"), recorded.map { it.url.encodedPath })
        assertEquals(1, recorded.count { it.url.encodedPath == takePath })
        assertEquals(0, refreshes.get())
    }

    @Test
    fun anExpiredAccessTokenIsRefreshedBeforeTheOnceTakeRequest() = runBlocking {
        val session = signIn()
        advance(15 * 60_000 + 1_000)

        val result = authorizedTake(session)

        assertEquals(expectedTake, result.body)
        assertEquals(listOf("/api/v1/auth/refresh", takePath), recorded.map { it.url.encodedPath })
        assertEquals(1, recorded.count { it.url.encodedPath == "/api/v1/auth/refresh" })
        assertEquals(1, recorded.count { it.url.encodedPath == takePath })
        assertEquals(1, refreshes.get())
        val refresh = recorded.first()
        assertEquals("POST", refresh.method)
        assertEquals("/api/v1/auth/refresh", refresh.url.encodedPath)
        assertEquals("""{"refresh_token":"refresh-0"}""", refresh.body?.utf8())
        val take = recorded.last()
        assertEquals("Bearer access-1", take.headers["Authorization"])
        assertEquals(
            """{"peer_device_id":"$PEER_DEVICE_ID","peer_trust_version":"$PEER_TRUST_VERSION"}""",
            take.body?.utf8(),
        )
    }

    private suspend fun signIn(): SessionState.SignedIn {
        manager.restore()
        manager.login(address, "alice@example.org", "password1")
        val session = manager.state.value as SessionState.SignedIn
        recorded.clear()
        return session
    }

    private suspend fun authorizedTake(session: SessionState.SignedIn): Success<KeyPackageTakeDto> =
        manager.authorizedOnce(session) { authorization ->
            takeKeyPackage(authorization, ROOM_ID, takeRequest, NotRepeatable)
        }

    private suspend fun assertErrorNotRetried(status: Int, code: String, message: String) {
        val session = signIn()
        handlers[takePath] = { error(status, code, message, retryAfter = "0") }

        val failure = failure { authorizedTake(session) }

        assertEquals(status, failure.status)
        assertEquals(code, failure.code)
        assertEquals(0L, failure.retryAfterSeconds)
        assertEquals(listOf(takePath), recorded.map { it.url.encodedPath })
        assertEquals(1, recorded.count { it.url.encodedPath == takePath })
        assertEquals(0, refreshes.get())
        assertEquals("Bearer access-0", recorded.single().headers["Authorization"])
        assertTrue(manager.state.value is SessionState.SignedIn)
    }

    private fun advance(millis: Long) {
        deviceNow += millis
        deviceElapsed += millis
    }

    private fun takeResponse(): MockResponse = MockResponse.Builder()
        .code(200)
        .body(takeBody())
        .build()

    private fun takeBody(padding: Int = 0): String {
        val extra = if (padding == 0) "" else ",\"pad\":\"${"x".repeat(padding)}\""
        return """{"room_id":"$ROOM_ID","user_id":"$PEER_USER_ID","device_id":"$PEER_DEVICE_ID",""" +
            """"reference":"$REFERENCE","wire":"$WIRE","wire_digest":"$WIRE_DIGEST",""" +
            """"trust_version":"$PEER_TRUST_VERSION","not_before":"$NOT_BEFORE","not_after":"$NOT_AFTER"$extra}"""
    }

    private fun tokenPair(n: Int) = MockResponse.Builder()
        .code(200)
        .addHeader("Date", DateTimeFormatter.RFC_1123_DATE_TIME.format(serverNow.atOffset(ZoneOffset.UTC)))
        .body(
            """{"user_id":"$USER_ID","token_type":"Bearer","access_token":"access-$n","refresh_token":"refresh-$n",""" +
                """"access_expires_at":"${serverNow.plusSeconds(15 * 60)}","refresh_expires_at":"2027-01-22T12:00:00Z"}""",
        )
        .build()

    private fun user() = MockResponse.Builder()
        .code(200)
        .body("""{"user_id":"$USER_ID","email":"alice@example.org","username":"alice"}""")
        .build()

    private fun error(
        status: Int,
        code: String,
        message: String,
        retryAfter: String? = null,
    ): MockResponse {
        val builder = MockResponse.Builder()
            .code(status)
            .body("""{"error":{"code":"$code","message":"$message"}}""")
        if (retryAfter != null) builder.addHeader("Retry-After", retryAfter)
        return builder.build()
    }

    private suspend fun failure(block: suspend () -> Any): ApiException {
        try {
            block()
        } catch (e: ApiException) {
            return e
        }
        fail("no failure")
        throw AssertionError()
    }

    private companion object {
        const val USER_ID = "00000000-0000-4000-8000-000000000001"
        const val PEER_USER_ID = "00000000-0000-4000-8000-000000000002"
        const val PEER_DEVICE_ID = "00000000-0000-4000-8000-0000000000a2"
        const val ROOM_ID = "00000000-0000-4000-8000-0000000000b1"
        const val REFERENCE = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val WIRE = "ab".repeat(64)
        val WIRE_DIGEST = "cd".repeat(32)
        const val PEER_TRUST_VERSION = "3"
        const val NOT_BEFORE = "1790000000"
        const val NOT_AFTER = "1790003600"
    }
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
