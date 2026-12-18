package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine

@OptIn(ExperimentalCoroutinesApi::class)
class MessageSearchControllerTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val bob = "00000000-0000-4000-8000-0000000000bb"
    private val carol = "00000000-0000-4000-8000-0000000000cc"
    private val room = "00000000-0000-4000-8000-000000000001"
    private val scopes = mutableListOf<CoroutineScope>()

    @After
    fun tearDown() {
        scopes.forEach { it.cancel() }
    }

    private fun TestScope.newController(
        search: suspend (String, String, String, String) -> MessageSearchPage,
        storedNames: suspend (List<String>) -> Map<String, String?> = { emptyMap() },
        loadNames: suspend (List<String>) -> Map<String, String?> = storedNames,
    ): MessageSearch {
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler))
        scopes += scope
        return MessageSearch(scope, me, search, storedNames, loadNames)
    }

    private fun message(sequence: Long, text: String = "text $sequence", sender: String = bob) = MessageEntity(
        roomId = room,
        sequence = sequence,
        messageId = "m$sequence",
        senderId = sender,
        clientMessageId = "c$sequence",
        text = text,
        attachments = "",
        createdAt = sequence * 1000,
    )

    @Test
    fun aLateAnswerForAnOldQueryCannotReplaceANewerQuery() = runTest {
        var oldResume: ((MessageSearchPage) -> Unit)? = null
        val calls = mutableListOf<String>()
        val controller = newController(search = { _, query, mode, cursor ->
            calls += "$query/$mode/$cursor"
            if (query == "old") {
                suspendCoroutine { continuation ->
                    oldResume = { page -> continuation.resume(page) }
                }
            } else {
                MessageSearchPage(listOf(message(2, text = "new result")), "")
            }
        })
        controller.open(room)
        controller.onQueryChange("old")
        controller.submit()
        runCurrent()
        assertNotNull(oldResume)

        controller.onQueryChange("new")
        controller.submit()
        advanceUntilIdle()
        assertEquals(listOf("new result"), controller.state.value.results.map { it.message.text })

        oldResume!!(MessageSearchPage(listOf(message(1, text = "old result")), ""))
        advanceUntilIdle()

        assertEquals(listOf("new result"), controller.state.value.results.map { it.message.text })
        assertNull(controller.state.value.error)
        assertEquals(listOf("old/prefix/", "new/prefix/"), calls)
    }

    @Test
    fun closingClearsThePanelAndDropsALateAnswer() = runTest {
        var pending: ((MessageSearchPage) -> Unit)? = null
        val controller = newController(search = { _, _, _, _ ->
            suspendCoroutine { continuation ->
                pending = { page -> continuation.resume(page) }
            }
        })
        controller.open(room)
        controller.onQueryChange("secret")
        controller.submit()
        runCurrent()
        assertNotNull(pending)

        controller.close()
        assertTrue(!controller.state.value.open)
        assertEquals(emptyList<String>(), controller.state.value.results.map { it.message.text })

        pending!!(MessageSearchPage(listOf(message(1, text = "late secret")), "1"))
        advanceUntilIdle()

        assertTrue(!controller.state.value.open)
        assertTrue(controller.state.value.results.isEmpty())
        assertNull(controller.state.value.error)
        assertTrue(controller.state.value.nextCursor.isEmpty())
    }

    @Test
    fun paginationCapturesQueryModeAndCursorAndAppends() = runTest {
        val calls = mutableListOf<String>()
        val controller = newController(search = { _, query, mode, cursor ->
            calls += "$query/$mode/$cursor"
            when (cursor) {
                "" -> MessageSearchPage(listOf(message(3), message(2)), nextCursor = "2")
                "2" -> MessageSearchPage(listOf(message(1)), nextCursor = "")
                else -> error("unexpected cursor $cursor")
            }
        })
        controller.open(room)
        controller.onQueryChange("paged")
        controller.onModeChange(MessageSearch.Mode.PHRASE)
        controller.submit()
        advanceUntilIdle()

        assertEquals(listOf(3L, 2L), controller.state.value.results.map { it.message.sequence })
        assertEquals("2", controller.state.value.nextCursor)

        controller.loadMore()
        advanceUntilIdle()

        assertEquals(listOf("paged/phrase/", "paged/phrase/2"), calls)
        assertEquals(listOf(3L, 2L, 1L), controller.state.value.results.map { it.message.sequence })
        assertTrue(controller.state.value.nextCursor.isEmpty())
        assertTrue(!controller.state.value.empty)
    }

    @Test
    fun retryRepeatsTheFailedQueryAndMode() = runTest {
        val calls = mutableListOf<String>()
        var fail = true
        val controller = newController(search = { _, query, mode, cursor ->
            calls += "$query/$mode/$cursor"
            if (fail) throw ApiException(0, ApiException.NETWORK, "offline")
            MessageSearchPage(listOf(message(1, text = "found")), "")
        })
        controller.open(room)
        controller.onQueryChange("retry me")
        controller.onModeChange(MessageSearch.Mode.PHRASE)
        controller.submit()
        advanceUntilIdle()

        assertEquals(ApiException.NETWORK, controller.state.value.error?.code)
        fail = false
        controller.retry()
        advanceUntilIdle()

        assertEquals(listOf("retry me/phrase/", "retry me/phrase/"), calls)
        assertEquals(listOf("found"), controller.state.value.results.map { it.message.text })
        assertNull(controller.state.value.error)
    }

    @Test
    fun storedNamesAreShownAndMissingNamesCanArriveLater() = runTest {
        val loaded = mutableListOf<List<String>>()
        val controller = newController(
            search = { _, _, _, _ ->
                MessageSearchPage(
                    listOf(message(1, sender = bob), message(2, sender = carol), message(3, sender = me)),
                    "",
                )
            },
            storedNames = { mapOf(bob to "bob") },
            loadNames = { ids ->
                loaded += ids
                mapOf(carol to "carol")
            },
        )
        controller.open(room)
        controller.onQueryChange("names")
        controller.submit()
        advanceUntilIdle()

        assertEquals(listOf(listOf(carol)), loaded)
        val results = controller.state.value.results
        assertEquals("bob", results[0].senderName)
        assertTrue(results[0].senderKnown)
        assertEquals("carol", results[1].senderName)
        assertTrue(results[1].senderKnown)
        assertTrue(results[2].senderKnown)
        assertNull(results[2].senderName)
    }
}
