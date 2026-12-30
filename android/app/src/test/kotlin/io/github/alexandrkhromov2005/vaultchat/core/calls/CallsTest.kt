package io.github.alexandrkhromov2005.vaultchat.core.calls

import io.github.alexandrkhromov2005.vaultchat.core.chat.ChatRequests
import io.github.alexandrkhromov2005.vaultchat.core.chat.Frame
import io.github.alexandrkhromov2005.vaultchat.core.net.Gateway
import io.github.alexandrkhromov2005.vaultchat.core.net.GatewayApi
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.net.call
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.SocketEffect
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import retrofit2.Response
import java.util.UUID
import java.util.concurrent.TimeUnit

class CallsTest {
    private val server = MockWebServer()
    private lateinit var requests: ChatRequests
    private lateinit var media: FakeCallMedia
    private lateinit var calls: Calls
    private val authorization = mutableListOf<String>()
    private val signalRequests = mutableListOf<String>()

    @Before
    fun setUp() {
        server.start()
        val http = OkHttpClient.Builder().addInterceptor { chain ->
            val request = chain.request()
            request.header("Authorization")?.let(authorization::add)
            if (request.method == "POST" && request.url.encodedPath.endsWith("/signal")) signalRequests += request.url.encodedPath
            chain.proceed(request)
        }.build()
        val api = Gateway(http).api(ServerAddress.parse("http://127.0.0.1:${server.port}", allowLocalCleartext = true))
        requests = object : ChatRequests {
            override suspend fun <T : Any> send(request: suspend GatewayApi.(String) -> Response<T>): T {
                return call { api.request("Bearer test") }.body
            }
        }
        media = FakeCallMedia()
        calls = Calls("alice", requests, mediaFactory = media)
    }

    @After
    fun tearDown() {
        calls.stop()
        server.close()
    }

    @Test
    fun calleeAcceptsOnlyAfterMicrophoneAndCleansUp() = runBlocking {
        val incoming = call("call-1", "ringing", caller = "bob", callee = "alice")
        enqueue("""{"calls":[$incoming]}""", call("call-1", "connecting", caller = "bob", callee = "alice"), turn(), call("call-1", "ended", caller = "bob", callee = "alice"))

        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        calls.accept()
        await("accepted") { calls.view.value?.state == "connecting" && calls.view.value?.owned == true }
        await("media") { media.started == 1 }
        assertEquals(1, media.prepared)
        calls.end()
        await("ended") { calls.view.value?.state == "ended" }
        assertEquals(1, media.closed)
        assertSingleBearerPrefix()
    }

    @Test
    fun microphoneControlIsLocalAndTracksActualStateAcrossRecovery() = runBlocking {
        val id = "call-1"
        val nextId = "call-2"
        val incoming = call(id, "ringing", caller = "bob", callee = "alice")
        val incomingNext = call(nextId, "ringing", caller = "bob", callee = "alice")
        val incomingId = java.util.concurrent.atomic.AtomicReference(id)
        val unexpected = java.util.concurrent.ConcurrentLinkedQueue<String>()
        server.dispatcher = object : mockwebserver3.Dispatcher() {
            override fun dispatch(request: mockwebserver3.RecordedRequest): MockResponse {
                val path = request.url.encodedPath
                val activeId = incomingId.get()
                val body = when {
                    path.endsWith("/accept") -> call(activeId, "connecting", caller = "bob", callee = "alice")
                    path.endsWith("/turn") -> turn()
                    path.endsWith("/signals") -> """{"signals":[]}"""
                    path.endsWith("/end") -> call(activeId, "ended", caller = "bob", callee = "alice")
                    request.method == "GET" && path == "/api/v1/calls" ->
                        """{"calls":[${if (activeId == id) incoming else incomingNext}]}"""
                    else -> {
                        unexpected.add(path)
                        return MockResponse.Builder().code(404).body("""{"error":"unexpected"}""").build()
                    }
                }
                return MockResponse.Builder().body(body).build()
            }
        }

        val gate = CompletableDeferred<Unit>()
        media.startGate = gate
        calls.reconcile()
        await("unowned ringing") { calls.view.value?.state == "ringing" }
        calls.setMicrophoneMuted(id, true)
        assertEquals(0, media.muteCommands.size)
        calls.accept()
        await("accepted") { calls.view.value?.owned == true }
        calls.setMicrophoneMuted(id, true)
        assertEquals(0, media.muteCommands.size)
        gate.complete(Unit)
        await("microphone ready") { calls.view.value?.canControlMicrophone == true }
        calls.setMicrophoneMuted("stale-call-id", true)
        assertEquals(0, media.muteCommands.size)
        calls.setMicrophoneMuted(id, true)
        assertEquals(true, media.muted)
        assertEquals(true, calls.view.value?.microphoneMuted)
        media.listener!!.connection(CallConnection.RECOVERING)
        assertEquals(true, calls.view.value?.microphoneMuted)
        media.listener!!.connection(CallConnection.DIRECT)
        assertEquals(true, calls.view.value?.microphoneMuted)
        calls.setMicrophoneMuted(id, false)
        assertEquals(false, media.muted)
        assertEquals(false, calls.view.value?.microphoneMuted)
        assertEquals(listOf(true, false), media.muteCommands)
        assertTrue(unexpected.isEmpty())

        media.rejectMute = true
        calls.setMicrophoneMuted(id, true)
        assertEquals(false, calls.view.value?.microphoneMuted)
        assertEquals(true, calls.view.value?.microphoneError)
        assertEquals(false, media.muted)
        media.rejectMute = false
        media.muteUnknown = true
        calls.setMicrophoneMuted(id, true)
        assertEquals(null, calls.view.value?.microphoneMuted)
        assertEquals(true, calls.view.value?.microphoneError)
        assertEquals(true, calls.view.value?.canControlMicrophone)
        val beforeUnsafeUnmute = media.muteCommands.size
        calls.setMicrophoneMuted(id, false)
        assertEquals(beforeUnsafeUnmute, media.muteCommands.size)
        media.muteUnknown = false
        calls.setMicrophoneMuted(id, true)
        assertEquals(true, calls.view.value?.microphoneMuted)
        assertEquals(false, calls.view.value?.microphoneError)
        calls.end()
        await("ended") { calls.view.value?.state == "ended" }
        assertEquals(false, calls.view.value?.canControlMicrophone)
        val count = media.muteCommands.size
        calls.setMicrophoneMuted(id, true)
        assertEquals(count, media.muteCommands.size)

        await("media closed") { media.closed == 1 }
        incomingId.set(nextId)
        media.rejectMute = false
        calls.dismiss()
        calls.reconcile()
        await("new call") { calls.view.value?.callId == nextId }
        calls.accept()
        await("new microphone ready") { calls.view.value?.canControlMicrophone == true }
        assertEquals(false, calls.view.value?.microphoneMuted)
        calls.setMicrophoneMuted(id, true)
        assertEquals(count, media.muteCommands.size)
        assertEquals(false, media.muted)
        calls.end()
        await("new call ended") { calls.view.value?.state == "ended" }
        assertTrue(unexpected.isEmpty())
    }

    @Test
    fun foregroundStartsBeforeMediaInitialization() = runBlocking {
        calls = Calls("alice", requests, mediaFactory = media, foreground = { active ->
            media.events += if (active) "foreground-start" else "foreground-stop"
        })
        val incoming = call("call-1", "ringing", caller = "bob", callee = "alice")
        enqueue("""{"calls":[$incoming]}""", call("call-1", "connecting", caller = "bob", callee = "alice"), turn(), call("call-1", "ended", caller = "bob", callee = "alice"))

        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        calls.accept()
        await("media") { media.started == 1 }
        calls.end()
        await("ended") { calls.view.value?.state == "ended" }

        assertEquals(listOf("foreground-start", "media", "foreground-stop"), media.events)
    }

    @Test
    fun mediaInitializationFailureStopsForeground() = runBlocking {
        calls = Calls("alice", requests, mediaFactory = media, foreground = { active ->
            media.events += if (active) "foreground-start" else "foreground-stop"
        })
        media.startError = IllegalStateException("synthetic media failure")
        val incoming = call("call-1", "ringing", caller = "bob", callee = "alice")
        enqueue("""{"calls":[$incoming]}""", call("call-1", "connecting", caller = "bob", callee = "alice"), turn())

        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        calls.accept()
        await("ended") { calls.view.value?.state == "ended" }

        assertEquals(listOf("foreground-start", "media", "foreground-stop"), media.events)
    }

    @Test
    fun callerReconcilesSignalsWithoutDuplicatingMedia() = runBlocking {
        val id = UUID.randomUUID().toString().replace("-", "").uppercase()
        enqueue(
            call(id, "ringing"), call(id, "ringing"), call(id, "connecting"), turn(),
            call(id, "active"), """{"state":"connecting","signal_seq":1}""",
            """{"signals":[{"signal_seq":1,"sender_device":"device-alice","sender_seq":1,"kind":"offer","payload":"synthetic-offer"},{"signal_seq":2,"sender_device":"device-bob","sender_seq":1,"kind":"answer","payload":"synthetic-answer"}]}""",
            call(id, "ended"),
        )

        calls.start("room-1")
        await("created") { calls.view.value?.state == "ringing" }
        calls.onEvent(Frame.CallEvent("call.accepted", id))
        await("media") { media.started == 1 }
        media.listener!!.connected()
        media.listener!!.remote()
        media.listener!!.connection(CallConnection.RELAY)
        await("relay transport") { calls.view.value?.connection == CallConnection.RELAY }
        await("active") { calls.view.value?.state == "active" }
        await("caller's outgoing microphone ready") { calls.view.value?.canControlMicrophone == true }
        calls.setMicrophoneMuted(id, true)
        assertEquals(true, media.muted)
        assertEquals(true, calls.view.value?.microphoneMuted)
        calls.setMicrophoneMuted(id, false)
        assertEquals(false, media.muted)
        assertEquals(false, calls.view.value?.microphoneMuted)
        media.listener!!.signal("offer", "synthetic-offer")
        calls.onEvent(Frame.CallEvent("call.signal", id))
        await("answer") { media.received.contains("answer") }
        assertEquals(1, media.started)
        assertEquals(listOf("answer"), media.received)
        calls.end()
        await("ended") { calls.view.value?.state == "ended" }
        assertEquals(1, media.closed)
        assertSingleBearerPrefix()
    }

    @Test
    fun callerAppliesActiveStateFromHeartbeatWhenConnectedRacesAccept() = runBlocking {
        calls.heartbeatIntervalMs = 100
        val id = UUID.randomUUID().toString().replace("-", "").uppercase()
        val gets = java.util.concurrent.atomic.AtomicInteger()
        server.dispatcher = object : mockwebserver3.Dispatcher() {
            override fun dispatch(request: mockwebserver3.RecordedRequest): MockResponse {
                val body = when {
                    request.method == "POST" && request.url.encodedPath == "/api/v1/calls" -> call(id, "ringing")
                    request.method == "GET" && request.url.encodedPath == "/api/v1/calls/$id" ->
                        if (gets.incrementAndGet() == 1) call(id, "ringing") else call(id, "connecting")
                    request.url.encodedPath.endsWith("/turn") -> turn()
                    // The caller's connected command lands before the callee's
                    // accept completes server-side, so it still says "connecting".
                    request.url.encodedPath.endsWith("/connected") -> call(id, "connecting")
                    // Only the heartbeat carries the real "active" state afterwards.
                    request.url.encodedPath.endsWith("/heartbeat") -> call(id, "active")
                    request.url.encodedPath.endsWith("/signals") -> """{"signals":[]}"""
                    request.url.encodedPath.endsWith("/end") -> call(id, "ended")
                    else -> return MockResponse.Builder().code(404).body("""{"error":"unexpected"}""").build()
                }
                return MockResponse.Builder().body(body).build()
            }
        }

        calls.start("room-1")
        await("created") { calls.view.value?.state == "ringing" }
        calls.onEvent(Frame.CallEvent("call.accepted", id))
        await("media") { media.started == 1 }
        media.listener!!.connected()
        await("active via heartbeat") { calls.view.value?.state == "active" }
        calls.end()
        await("ended") { calls.view.value?.state == "ended" }
        assertEquals(1, media.closed)
        assertSingleBearerPrefix()
    }

    @Test
    fun calleeAnswersOfferDuringSignalCatchUp() = runBlocking {
        media.answerOnOffer = true
        enqueue(
            """{"calls":[${call("call-1", "ringing", caller = "bob", callee = "alice")}]}""",
            call("call-1", "connecting", caller = "bob", callee = "alice"),
            turn(),
            """{"signals":[{"signal_seq":1,"sender_device":"device-bob","sender_seq":1,"kind":"offer","payload":"synthetic-offer"}]}""",
            """{"state":"connecting","signal_seq":2}""",
            call("call-1", "ended", caller = "bob", callee = "alice"),
        )

        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        calls.accept()
        await("media") { media.started == 1 }
        calls.onEvent(Frame.CallEvent("call.signal", "call-1"))
        await("answer") { media.answerSent }
        assertEquals(listOf("offer"), media.received)
        calls.end()
        await("ended") { calls.view.value?.state == "ended" }
        assertSingleBearerPrefix()
    }

    @Test
    fun mediaStartCatchesUpPendingSignals() = runBlocking {
        val gate = CompletableDeferred<Unit>()
        media.startGate = gate
        enqueue(
            """{"calls":[${call("call-1", "ringing", caller = "bob", callee = "alice")}]}""",
            call("call-1", "connecting", caller = "bob", callee = "alice"),
            turn(),
            """{"signals":[{"signal_seq":1,"sender_device":"device-bob","sender_seq":1,"kind":"offer","payload":"synthetic-offer"}]}""",
            call("call-1", "ended", caller = "bob", callee = "alice"),
        )

        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        calls.accept()
        await("media start") { media.events.contains("media") }
        calls.onEvent(Frame.CallEvent("call.signal", "call-1"))
        await("pending signal fetched") { calls.rtcDiagnostics().contains("cursor=1") }
        gate.complete(Unit)

        await("pending offer") { media.received == listOf("offer") }
        calls.end()
        await("ended") { calls.view.value?.state == "ended" }
        assertSingleBearerPrefix()
    }

    @Test
    fun candidateSignalRetriesPastTransientOutage() = runBlocking {
        media.candidateOnStart = true
        enqueue(
            """{"calls":[${call("call-1", "ringing", caller = "bob", callee = "alice")}]}""",
            call("call-1", "connecting", caller = "bob", callee = "alice"),
            turn(),
        )
        repeat(10) {
            server.enqueue(MockResponse.Builder().code(500).body("""{"error":"synthetic outage"}""").build())
        }
        enqueue("""{"state":"connecting","signal_seq":1}""", call("call-1", "ended", caller = "bob", callee = "alice"))

        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        calls.accept()

        await("media after candidate retry", 300) { media.started == 1 }
        assertTrue("candidate was not retried past three failures: $signalRequests", signalRequests.size > 3)
        calls.end()
        await("ended") { calls.view.value?.state == "ended" }
        calls.dismiss()
        assertSingleBearerPrefix()
    }

    @Test
    fun stalledOutgoingCandidateDoesNotBlockIncomingSignals() = runBlocking {
        enqueue(
            """{"calls":[${call("call-1", "ringing", caller = "bob", callee = "alice")}]}""",
            call("call-1", "connecting", caller = "bob", callee = "alice"),
            turn(),
        )
        server.enqueue(MockResponse.Builder().headersDelay(5, TimeUnit.SECONDS)
            .body("""{"state":"connecting","signal_seq":2}""").build())
        enqueue(
            """{"signals":[{"signal_seq":1,"sender_device":"device-bob","sender_seq":1,"kind":"candidate","payload":"remote-candidate"},{"signal_seq":2,"sender_device":"device-alice","sender_seq":1,"kind":"candidate","payload":"local-candidate"}]}""",
            call("call-1", "ended", caller = "bob", callee = "alice"),
        )

        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        calls.accept()
        await("media") { media.started == 1 }
        launch { media.listener!!.signal("candidate", "local-candidate") }
        await("outgoing candidate") { signalRequests.isNotEmpty() }
        calls.onEvent(Frame.CallEvent("call.signal", "call-1"))

        await("incoming candidate", 40) { media.receivedPayloads == listOf("remote-candidate") }
        calls.end()
        await("ended") { calls.view.value?.state == "ended" }
        assertSingleBearerPrefix()
    }

    @Test
    fun serverEndedDuringLocalEndReleasesMedia() = runBlocking {
        enqueue(
            """{"calls":[${call("call-1", "ringing", caller = "bob", callee = "alice")}]}""",
            call("call-1", "connecting", caller = "bob", callee = "alice"),
            turn(),
        )
        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        calls.accept()
        await("media") { media.started == 1 }
        server.enqueue(MockResponse.Builder().code(404).body("""{"error":"ended"}""").build())

        calls.end()
        await("ended") { calls.view.value?.state == "ended" }
        assertEquals(1, media.closed)
        assertSingleBearerPrefix()
    }

    @Test
    fun networkRetryReusesCommandId() = runBlocking {
        val id = UUID.randomUUID().toString().replace("-", "").uppercase()
        server.enqueue(MockResponse.Builder().onResponseStart(SocketEffect.CloseSocket()).build())
        enqueue(call(id, "ringing"), call(id, "ringing"))

        calls.start("room-1")
        await("created after retry") { calls.view.value?.state == "ringing" }
        val first = server.takeRequest().body!!.utf8()
        val second = server.takeRequest().body!!.utf8()
        val command = """"command_id":"([^"]+)"""".toRegex()
        val firstId = command.find(first)!!.groupValues[1]
        assertEquals(firstId, command.find(second)!!.groupValues[1])
        assertSingleBearerPrefix()
    }

    @Test
    fun callerCancelsRingingCallWithoutNestedCommandLock() = runBlocking {
        enqueue(call("call-1", "ringing"), call("call-1", "ringing"), call("call-1", "ended"))

        calls.start("room-1")
        await("created") { calls.view.value?.state == "ringing" }
        calls.cancel()

        await("cancelled") { calls.view.value?.state == "ended" }
        assertEquals(1, media.closed)
        assertEquals(3, server.requestCount)
        assertSingleBearerPrefix()
    }

    @Test
    fun serverMissingCallDuringRefreshFinishesIt() = runBlocking {
        enqueue(call("call-1", "ringing"), call("call-1", "ringing"))
        calls.start("room-1")
        await("created") { calls.view.value?.state == "ringing" }
        server.enqueue(MockResponse.Builder().code(404).body("""{"error":"not_found"}""").build())

        calls.onEvent(Frame.CallEvent("call.ended", "call-1"))

        await("expired") { calls.view.value?.state == "ended" }
        assertEquals(1, media.closed)
        assertSingleBearerPrefix()
    }

    @Test
    fun expiredIncomingCallDoesNotBlockNewIncomingCall() = runBlocking {
        enqueue("""{"calls":[${call("old-call", "ringing", caller = "bob", callee = "alice")}]}""")
        calls.reconcile()
        await("old incoming") { calls.view.value?.callId == "old-call" }
        enqueue("""{"calls":[${call("new-call", "ringing", caller = "bob", callee = "alice")}]}""")
        server.enqueue(MockResponse.Builder().code(404).body("""{"error":"not_found"}""").build())

        calls.onEvent(Frame.CallEvent("call.created", "new-call"))

        await("new incoming") { calls.view.value?.callId == "new-call" && calls.view.value?.state == "ringing" }
        assertSingleBearerPrefix()
    }

    @Test
    fun acceptingExpiredIncomingCallReleasesPreparedMedia() = runBlocking {
        enqueue("""{"calls":[${call("call-1", "ringing", caller = "bob", callee = "alice")}]}""")
        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        server.enqueue(MockResponse.Builder().code(404).body("""{"error":"not_found"}""").build())

        calls.accept()

        await("expired") { calls.view.value?.state == "ended" }
        assertEquals(1, media.prepared)
        assertEquals(1, media.closed)
        assertSingleBearerPrefix()
    }

    @Test
    fun serverErrorDuringReconcileRefreshKeepsCurrentCall() = runBlocking {
        refreshFailureKeepsCurrentCall(MockResponse.Builder().code(500).body("""{"error":"internal"}""").build())
    }

    @Test
    fun networkFailureDuringReconcileRefreshKeepsCurrentCall() = runBlocking {
        refreshFailureKeepsCurrentCall(*Array(6) { MockResponse.Builder().onResponseStart(SocketEffect.CloseSocket()).build() })
    }

    private suspend fun refreshFailureKeepsCurrentCall(vararg failures: MockResponse) {
        enqueue("""{"calls":[${call("old-call", "ringing", caller = "bob", callee = "alice")}]}""")
        calls.reconcile()
        await("old incoming") { calls.view.value?.callId == "old-call" }
        enqueue("""{"calls":[${call("new-call", "ringing", caller = "bob", callee = "alice")}]}""")
        failures.forEach(server::enqueue)

        calls.onEvent(Frame.CallEvent("call.created", "new-call"))

        await("refresh attempted") { server.requestCount >= 3 }
        delay(500)
        assertTrue("refresh must fail, not wait for a response", server.requestCount <= 2 + failures.size)
        assertEquals("old-call", calls.view.value?.callId)
        assertEquals("ringing", calls.view.value?.state)
        assertSingleBearerPrefix()
    }

    @Test
    fun serverErrorOnAcceptKeepsRingingCall() = runBlocking {
        enqueue("""{"calls":[${call("call-1", "ringing", caller = "bob", callee = "alice")}]}""")
        calls.reconcile()
        await("incoming") { calls.view.value?.state == "ringing" }
        server.enqueue(MockResponse.Builder().code(500).body("""{"error":"internal"}""").build())

        calls.accept()

        await("error shown") { calls.view.value?.error != null }
        assertEquals("ringing", calls.view.value?.state)
        assertEquals(0, media.closed)
        assertSingleBearerPrefix()
    }

    @Test
    fun permissionFailureDoesNotCreateCall() = runBlocking {
        media.prepareError = SecurityException("denied")
        calls.start("room-1")
        await("local rejection") { calls.view.value?.state == "ended" }
        assertEquals(0, server.requestCount)
        assertEquals(1, media.closed)
        assertSingleBearerPrefix()
    }

    private fun assertSingleBearerPrefix() {
        assertTrue(authorization.all { it == "Bearer test" })
    }

    private fun enqueue(vararg bodies: String) {
        bodies.forEach { body -> server.enqueue(MockResponse.Builder().body(body).build()) }
    }

    private suspend fun await(description: String, attempts: Int = 100, condition: suspend () -> Boolean) {
        repeat(attempts) {
            if (condition()) return
            delay(50)
        }
        throw AssertionError("Timed out: $description; view=${calls.view.value}")
    }

    private fun call(id: String, state: String, caller: String = "alice", callee: String = "bob") =
        """{"call_id":"$id","room_id":"room-1","state":"$state","state_version":1,"caller_id":"$caller","callee_id":"$callee"}"""

    private fun turn() = """{"ice_servers":[],"ttl":600}"""
}

private class FakeCallMedia : CallMediaFactory, CallMedia {
    var prepared = 0
    var started = 0
    var closed = 0
    var prepareError: Exception? = null
    var startError: Exception? = null
    var startGate: CompletableDeferred<Unit>? = null
    val events = mutableListOf<String>()
    var listener: CallMediaListener? = null
    var answerOnOffer = false
    var answerSent = false
    var candidateOnStart = false
    var muted = false
    var rejectMute = false
    var muteUnknown = false
    val muteCommands = mutableListOf<Boolean>()
    val received = mutableListOf<String>()
    val receivedPayloads = mutableListOf<String>()

    override fun create(): CallMedia = this

    override suspend fun prepare() {
        prepareError?.let { throw it }
        prepared++
        muted = false
    }

    override suspend fun start(role: CallRole, iceServers: List<io.github.alexandrkhromov2005.vaultchat.core.net.IceServerDto>, listener: CallMediaListener) {
        events += "media"
        startError?.let { throw it }
        startGate?.await()
        this.listener = listener
        if (candidateOnStart) listener.signal("candidate", "synthetic-candidate")
        started++
    }

    override suspend fun receive(kind: String, payload: String) {
        if (started == 0) return
        received += kind
        receivedPayloads += payload
        if (kind == "offer" && answerOnOffer) {
            listener!!.signal("answer", "synthetic-answer")
            answerSent = true
        }
    }

    override fun setMicrophoneMuted(muted: Boolean): Boolean? {
        muteCommands += muted
        if (muteUnknown) return null
        if (!rejectMute) this.muted = muted
        return this.muted
    }

    override fun close() {
        closed++
    }
}
