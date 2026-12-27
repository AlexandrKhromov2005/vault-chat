package io.github.alexandrkhromov2005.vaultchat.core.session

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.Gateway
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import okhttp3.OkHttpClient
import org.junit.Assert.*
import org.junit.Test
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class ServerSwitchSessionManagerTest {
    private class Mem(var value: StoredSession? = null) : SessionStore {
        override suspend fun load() = value
        override suspend fun save(session: StoredSession) { value = session }
        override suspend fun clear() { value = null }
    }
    private class Index : AccountIndexStore {
        var value: AccountSessionIndex? = null
        override suspend fun load() = value
        override suspend fun save(index: AccountSessionIndex) { value = index }
    }
    private val now = Instant.parse("2026-10-27T12:00:00Z")
    private val user = "same-user"
    private fun server(prefix: String, requests: MutableList<String>, hold: CountDownLatch? = null,
                       started: CountDownLatch? = null,
                       holdMe: CountDownLatch? = null, startedMe: CountDownLatch? = null,
                       meCode: Int = 200): MockWebServer {
        val sequence = AtomicInteger()
        return MockWebServer().apply {
            dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val path = request.url.encodedPath
                    requests += "$path ${request.body?.utf8().orEmpty()}"
                    if (path == "/api/v1/auth/logout") return MockResponse.Builder().code(204).build()
                    if (path == "/api/v1/auth/me") {
                        startedMe?.countDown()
                        holdMe?.await(5, TimeUnit.SECONDS)
                        return MockResponse.Builder().code(meCode).body(if (meCode == 200)
                            """{"user_id":"$user","username":"$prefix-user"}"""
                        else """{"error":{"code":"unavailable","message":"old origin"}}""").build()
                    }
                    if (path != "/api/v1/auth/refresh") return MockResponse.Builder().code(404).build()
                    started?.countDown()
                    hold?.await(5, TimeUnit.SECONDS)
                    val n = sequence.incrementAndGet()
                    return MockResponse.Builder().code(200)
                        .addHeader("Date", DateTimeFormatter.RFC_1123_DATE_TIME.format(now.atOffset(ZoneOffset.UTC)))
                        .body("""{"user_id":"$user","token_type":"Bearer","access_token":"$prefix-access-$n","refresh_token":"$prefix-refresh-$n","access_expires_at":"${now.plusSeconds(900)}","refresh_expires_at":"${now.plusSeconds(86400)}"}""")
                        .build()
                }
            }
            start()
        }
    }
    private fun address(server: MockWebServer) = ServerAddress.parse("http://127.0.0.1:${server.port}", true)
    private fun requests(): MutableList<String> = Collections.synchronizedList(mutableListOf())
    private data class Fixture(val registry: AccountSessionRegistry, val manager: SessionManager,
                               val a: ServerAccountReference, val b: ServerAccountReference)
    private suspend fun fixture(a: MockWebServer, b: MockWebServer): Fixture {
        val files = mutableMapOf<ServerAccountScope, Mem>()
        val registry = AccountSessionRegistry(Index(), { scope -> ScopedSessionStore(scope, files.getOrPut(scope) { Mem() }) }, true)
        val ar = ServerAccountReference(address(a).toString(), user)
        val br = ServerAccountReference(address(b).toString(), user)
        registry.saveAndSelect(StoredSession(ar.server, user, "Alice A", "A-refresh-0"))
        registry.saveAndSelect(StoredSession(br.server, user, "Alice B", "B-refresh-0"))
        registry.select(ar)
        val manager = SessionManager(Mem(), Gateway(OkHttpClient.Builder().callTimeout(5, TimeUnit.SECONDS).build()),
            true, { now.toEpochMilli() }, { System.nanoTime() / 1_000_000 }, registry)
        manager.restore()
        return Fixture(registry, manager, ar, br)
    }

    @Test
    fun sameUserOnTwoServersNeverSendsOtherOriginsTokenAndCanReturn() = runBlocking {
        val ar = requests();val br = requests()
        server("A", ar).use { a -> server("B", br).use { b ->
            val f = fixture(a, b); val m = f.manager
            val first = m.state.value as SessionState.SignedIn
            assertEquals("A-access-1", m.accessToken())
            assertTrue(m.switchAccount(f.b, first))
            val second = m.state.value as SessionState.SignedIn
            assertFalse(m.switchAccount(f.a, first))
            try { m.authorized(first) { me(it) }; fail("stale session request succeeded") } catch (_: ApiException) { }
            assertEquals("B-access-1", m.accessToken())
            assertTrue(m.switchAccount(f.a, second))
            assertEquals("A-access-2", m.accessToken())
            assertTrue(ar.toList().all { !it.contains("B-refresh") })
            assertTrue(br.toList().all { !it.contains("A-refresh") })
            assertTrue(ar.last().contains("A-refresh-1"))
            assertTrue(br.single().contains("B-refresh-0"))
            assertEquals(2, m.retainedAccounts.value!!.size)
        } }
    }

    @Test
    fun switchWaitsForSentRefreshAndNewLoginScreenPreservesOldAccount() = runBlocking {
        val ar = requests();val br = requests();val hold=CountDownLatch(1);val started=CountDownLatch(1)
        server("A", ar, hold, started).use { a -> server("B", br).use { b ->
            val f = fixture(a,b);val m=f.manager;val first=m.state.value as SessionState.SignedIn
            val refreshing=async(Dispatchers.IO) { m.accessToken() }
            assertTrue(started.await(5,TimeUnit.SECONDS))
            val switching=async(Dispatchers.IO) { m.switchAccount(f.b,first) }
            delay(100)
            assertFalse(switching.isCompleted)
            hold.countDown()
            assertEquals("A-access-1",refreshing.await())
            assertTrue(switching.await())
            val second=m.state.value as SessionState.SignedIn
            assertTrue(m.deactivateForAnotherAccount(second))
            assertEquals(SessionState.SignedOut(SessionState.Reason.SWITCH),m.state.value)
            assertEquals(2,m.retainedAccounts.value!!.size)
            assertTrue(m.switchAccount(f.a,m.state.value))
            assertEquals("A-access-2",m.accessToken())
            assertTrue(ar.last().contains("A-refresh-1"))
        } }
    }

    @Test
    fun oldOriginResponseIsNeverReturnedAfterSwitch() = runBlocking {
        for (code in listOf(200, 503)) {
            val ar=requests();val br=requests();val started=CountDownLatch(1);val release=CountDownLatch(1)
            server("A",ar,holdMe=release,startedMe=started,meCode=code).use { a -> server("B",br).use { b ->
                val f=fixture(a,b);val m=f.manager;val first=m.state.value as SessionState.SignedIn
                assertEquals("A-access-1",m.accessToken())
                val old=async(Dispatchers.IO) { runCatching { m.authorized(first) { me(it) } } }
                try {
                    assertTrue(started.await(5,TimeUnit.SECONDS))
                    assertTrue(m.switchAccount(f.b,first))
                } finally { release.countDown() }
                val error=old.await().exceptionOrNull() as ApiException
                assertEquals(401,error.status)
                val second=m.state.value as SessionState.SignedIn
                assertEquals("B-user",m.authorized(second) { me(it) }.body.username)
                assertEquals(1,ar.count { it.startsWith("/api/v1/auth/me") })
                assertEquals(1,br.count { it.startsWith("/api/v1/auth/me") })
            } }
        }
    }

}
