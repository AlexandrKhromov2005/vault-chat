package io.github.alexandrkhromov2005.vaultchat.core.net

import kotlinx.coroutines.runBlocking
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class ThreadWireTest {
    private val server = MockWebServer()
    private lateinit var api: GatewayApi

    @Before
    fun setUp() {
        server.start()
        val http = OkHttpClient.Builder().build()
        api = Gateway(http).api(ServerAddress.parse("http://127.0.0.1:${server.port}", allowLocalCleartext = true))
    }

    @After
    fun tearDown() {
        server.close()
    }

    private val roomId = "00000000-0000-4000-8000-000000000001"
    private val rootId = "00000000-0000-4000-8000-000000000011"
    private val replyId = "00000000-0000-4000-8000-000000000012"

    private fun messageJson(
        id: String,
        sequence: Long = 1,
        extra: String = "",
    ): String = """{"message_id":"$id","room_id":"$roomId","sender_id":"00000000-0000-4000-8000-0000000000aa","client_message_id":"client-$id","text":"text","sequence":$sequence,"created_at":"2026-12-21T12:00:00Z"$extra}"""

    @Test
    fun messageReadsThreadAndTombstoneFields() = runBlocking {
        val extra = ",\"thread_root_id\":\"$rootId\",\"reply_count\":3,\"last_reply_sequence\":15," +
            "\"last_reply_at\":\"2026-12-21T12:05:00Z\",\"deleted_at\":\"2026-12-21T12:06:00Z\",\"revision\":4"
        server.enqueue(MockResponse.Builder().body(messageJson(replyId, sequence = 12, extra = extra)).build())

        val message = api.sendMessage("Bearer t", roomId, SendMessageRequest("client-$replyId", "text")).body()!!

        assertEquals(rootId, message.threadRootId)
        assertEquals(3L, message.replyCount)
        assertEquals(15L, message.lastReplySequence)
        assertEquals("2026-12-21T12:05:00Z", message.lastReplyAt)
        assertEquals("2026-12-21T12:06:00Z", message.deletedAt)
        assertEquals(4L, message.revision)
    }

    @Test
    fun messageWithoutThreadFieldsKeepsCompatibility() = runBlocking {
        server.enqueue(MockResponse.Builder().body(messageJson(replyId)).build())

        val message = api.sendMessage("Bearer t", roomId, SendMessageRequest("client-$replyId", "text")).body()!!

        assertNull(message.threadRootId)
        assertEquals(0L, message.replyCount)
        assertNull(message.lastReplySequence)
        assertNull(message.lastReplyAt)
        assertNull(message.deletedAt)
        assertEquals(0L, message.revision)
    }

    @Test
    fun sendMessageOmitsThreadRootUntilSet() = runBlocking {
        server.enqueue(MockResponse.Builder().body(messageJson(replyId)).build())
        server.enqueue(MockResponse.Builder().body(messageJson(replyId)).build())

        api.sendMessage("Bearer t", roomId, SendMessageRequest("client-1", "plain"))
        val plain = server.takeRequest()
        assertEquals("""{"client_message_id":"client-1","text":"plain"}""", plain.body?.utf8())

        api.sendMessage("Bearer t", roomId, SendMessageRequest("client-2", "reply", threadRootId = rootId))
        val reply = server.takeRequest()
        assertEquals(
            """{"client_message_id":"client-2","text":"reply","thread_root_id":"$rootId"}""",
            reply.body?.utf8(),
        )
    }

    @Test
    fun listRepliesUsesTheThreadEndpointAndPassesQueryParameters() = runBlocking {
        val rootExtra = ",\"reply_count\":1,\"last_reply_sequence\":2,\"last_reply_at\":\"2026-12-21T12:01:00Z\""
        val replyExtra = ",\"thread_root_id\":\"$rootId\",\"revision\":1"
        val page = """{"root":${messageJson(rootId, sequence = 1, extra = rootExtra)},""" +
            """"messages":[${messageJson(replyId, sequence = 2, extra = replyExtra)}],"next_cursor":"next-20"}"""
        server.enqueue(MockResponse.Builder().body(page).build())

        val result = api.listReplies("Bearer t", roomId, rootId, cursor = "cur-1", after = null, limit = 20).body()!!

        assertEquals(rootId, result.root.messageId)
        assertEquals(1L, result.root.replyCount)
        assertEquals(2L, result.root.lastReplySequence)
        assertEquals(replyId, result.messages.single().messageId)
        assertEquals(rootId, result.messages.single().threadRootId)
        assertNull(result.messages.single().lastReplySequence)
        assertEquals("next-20", result.nextCursor)

        val request = server.takeRequest()
        assertEquals("GET", request.method)
        assertEquals("/api/v1/rooms/$roomId/messages/$rootId/replies", request.url.encodedPath)
        assertEquals("Bearer t", request.headers["Authorization"])
        assertEquals("20", request.url.queryParameter("limit"))
        assertEquals("cur-1", request.url.queryParameter("cursor"))
        assertNull(request.url.queryParameter("after"))
        assertEquals(setOf("cursor", "limit"), request.url.queryParameterNames)
    }

    @Test
    fun listRepliesOmitsNullCursorAndPassesAfter() = runBlocking {
        val page = """{"root":${messageJson(rootId)},"messages":[],"next_cursor":""}"""
        server.enqueue(MockResponse.Builder().body(page).build())

        val result = api.listReplies("Bearer t", roomId, rootId, cursor = null, after = "15", limit = 30).body()!!

        assertEquals(rootId, result.root.messageId)
        assertEquals(0, result.messages.size)
        assertEquals("", result.nextCursor)

        val request = server.takeRequest()
        assertEquals("GET", request.method)
        assertEquals("/api/v1/rooms/$roomId/messages/$rootId/replies", request.url.encodedPath)
        assertEquals("30", request.url.queryParameter("limit"))
        assertEquals("15", request.url.queryParameter("after"))
        assertNull(request.url.queryParameter("cursor"))
        assertEquals(setOf("after", "limit"), request.url.queryParameterNames)
    }
}
