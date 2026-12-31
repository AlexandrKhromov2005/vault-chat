package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.content.ComponentName
import android.content.Context
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.ChatSession
import io.github.alexandrkhromov2005.vaultchat.core.chat.ChatSessionDeps
import io.github.alexandrkhromov2005.vaultchat.core.chat.FakeChatServer
import io.github.alexandrkhromov2005.vaultchat.core.chat.SessionFiles
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDatabase
import io.github.alexandrkhromov2005.vaultchat.core.chat.parseMicros
import io.github.alexandrkhromov2005.vaultchat.core.net.GatewayApi
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageDto
import io.github.alexandrkhromov2005.vaultchat.core.net.MessagePage
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.AccessGrant
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import retrofit2.Response
import java.util.Locale

// Message search UI contract for ConversationScreen (docs/chat/messages.md, #190).
// The top bar search action is described as SEARCH_ACTION. The panel and its
// states use the test tags below; result rows are clickable and tagged with
// their message sequence, and the selected timeline message is tagged
// HIGHLIGHTED_TAG.
private const val SEARCH_ACTION = "search messages"
private const val QUERY_TAG = "message-search-query"
private const val PREFIX_TAG = "message-search-mode-prefix"
private const val PHRASE_TAG = "message-search-mode-phrase"
private const val SUBMIT_TAG = "message-search-submit"
private const val CLOSE_TAG = "message-search-close"
private const val STATUS_TAG = "message-search-status"
private const val LOADING_TAG = "message-search-loading"
private const val ERROR_TAG = "message-search-error"
private const val RETRY_TAG = "message-search-retry"
private const val MORE_TAG = "message-search-more"
private const val RESULTS_TAG = "message-search-results"
private const val RESULT_TAG_PREFIX = "message-search-result-"
private const val HIGHLIGHTED_TAG = "message-highlighted"
private const val ROOM_TITLE = "search room"

private fun resultTag(sequence: Long) = "$RESULT_TAG_PREFIX$sequence"

/**
 * Behavioral Compose contract for message search in an open plain room. On the
 * current screen the top bar has no SEARCH_ACTION node, so these tests fail at
 * runtime on the first search interaction without referencing production
 * symbols that do not exist yet.
 */
@RunWith(SharedNativeRobolectricTestRunner::class)
class MessageSearchTest {
    private val compose = createComposeRule()
    private val temporary = TemporaryFolder()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule(temporary).around { base, _ ->
        object : Statement() {
            override fun evaluate() {
                val context = ApplicationProvider.getApplicationContext<Context>()
                shadowOf(context.packageManager).addActivityIfNotPresent(ComponentName(context, ComponentActivity::class.java))
                try { base.evaluate() } finally { tearDownAfterComposition() }
            }
        }
    }.around(compose)

    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val bob = "00000000-0000-4000-8000-0000000000bb"
    private val server = FakeChatServer(me)

    private val deps = object : ChatSessionDeps {
        override val foreground: StateFlow<Boolean> = MutableStateFlow(false)
        override val network: StateFlow<Any?> = MutableStateFlow(null)
        override val elapsed: () -> Long = { System.nanoTime() / 1_000_000 }

        override suspend fun <T : Any> send(session: SessionState.SignedIn, request: suspend GatewayApi.(String) -> Response<T>): T =
            server.requests.send(request)

        override suspend fun grant(session: SessionState.SignedIn, minValidityMs: Long): AccessGrant = error("no socket")

        override suspend fun renew(session: SessionState.SignedIn, rejected: String): AccessGrant = error("no socket")

        override fun openSocket(session: SessionState.SignedIn, listener: WebSocketListener): WebSocket = error("no socket")
    }

    private lateinit var database: ChatDatabase
    private lateinit var chat: ChatSession
    private lateinit var roomId: String

    private class TestOwner : ViewModelStoreOwner {
        override val viewModelStore = ViewModelStore()
    }
    private val owners = mutableListOf<TestOwner>()

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        val signedIn = SessionState.SignedIn(ServerAddress.parse("https://chat.example.org", allowLocalCleartext = false), me, "me")
        chat = ChatSession(
            signedIn,
            "test.db",
            database,
            SessionFiles(temporary.newFolder("cache"), temporary.newFolder("staging")),
            deps,
            onReleased = {},
        )
        roomId = server.addChannel(1, name = ROOM_TITLE)
        server.profiles[bob] = "bob"
    }

    private fun tearDownAfterComposition() {
        // The outer rule runs after Compose disposal, not before it. The
        // custom ViewModel owners must also release their paging collectors.
        owners.forEach { it.viewModelStore.clear() }
        if (::chat.isInitialized) {
            chat.end(background = CoroutineScope(Dispatchers.IO))
            runBlocking { withTimeout(10_000) { chat.awaitStopped() } }
        }
        if (::database.isInitialized) database.close()
    }

    private fun store(room: String = roomId, n: Int, text: String, sender: String = bob): MessageDto =
        server.store(room, sender, server.id(4, n), text)

    private fun sync() {
        runBlocking {
            assertNull(chat.sync.syncNow())
            chat.sync.awaitProfiles()
        }
    }

    private fun showRoom(room: String = roomId, title: String = ROOM_TITLE) {
        compose.setContent {
            val owner = remember(room) { TestOwner().also { owners += it } }
            CompositionLocalProvider(LocalViewModelStoreOwner provides owner) {
                key(room) { ConversationScreen(chat, room, onBack = {}, onMembers = {}) }
            }
        }
        waitForText(title)
    }

    private fun syncAndShow(room: String = roomId, title: String = ROOM_TITLE) {
        sync()
        showRoom(room, title)
    }

    private fun waitForText(text: String) {
        compose.waitUntil(5_000) {
            compose.onAllNodesWithText(text, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
        }
        compose.waitForIdle()
    }

    private fun hasTag(tag: String): Boolean =
        compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitForTag(tag: String, timeoutMs: Long = 5_000) {
        try {
            compose.waitUntil(timeoutMs) { hasTag(tag) }
        } catch (e: Throwable) {
            throw AssertionError("expected node with tag $tag; calls=${server.calls()}", e)
        }
        compose.waitForIdle()
    }

    private fun waitForTagGone(tag: String, timeoutMs: Long = 5_000) {
        compose.waitUntil(timeoutMs) { !hasTag(tag) }
        compose.waitForIdle()
    }

    private fun openSearch() {
        compose.onNodeWithContentDescription(SEARCH_ACTION).performClick()
        waitForTag(QUERY_TAG)
    }

    private fun runSearch(query: String, mode: String = "prefix", replace: Boolean = false) {
        if (replace) {
            compose.onNodeWithTag(QUERY_TAG).performTextReplacement(query)
        } else {
            compose.onNodeWithTag(QUERY_TAG).performTextInput(query)
        }
        compose.onNodeWithTag(if (mode == "prefix") PREFIX_TAG else PHRASE_TAG).performClick()
        compose.onNodeWithTag(SUBMIT_TAG).performClick()
    }

    private fun searchLog(
        room: String = roomId,
        query: String,
        mode: String,
        cursor: String = "",
        limit: Int = 20,
    ) = "messages search $room query=$query mode=$mode cursor=$cursor limit=$limit"

    private fun searchCalls(room: String? = null): List<String> =
        server.calls().filter { call ->
            call.startsWith("messages search ") && (room == null || call.startsWith("messages search $room "))
        }

    private fun waitForSearchCalls(count: Int, room: String? = null) {
        compose.waitUntil(5_000) { searchCalls(room).size >= count }
        compose.waitForIdle()
    }

    private fun collectText(node: SemanticsNode, out: MutableList<String>) {
        node.config.getOrNull(SemanticsProperties.Text)?.forEach { out += it.text }
        node.config.getOrNull(SemanticsProperties.ContentDescription)?.let { out += it }
        node.children.forEach { collectText(it, out) }
    }

    private fun nodeText(tag: String): String {
        val out = mutableListOf<String>()
        compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().forEach { collectText(it, out) }
        return out.joinToString("\n")
    }

    private fun resultText(sequence: Long) = nodeText(resultTag(sequence))

    private fun isDisabled(node: SemanticsNode): Boolean =
        node.config.getOrNull(SemanticsProperties.Disabled) != null

    private fun hasEnabledTag(tag: String): Boolean =
        compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().any { !isDisabled(it) }

    private fun resultList() = compose.onNodeWithTag(RESULTS_TAG, useUnmergedTree = true)

    /** Lazy layout membership, independent of which rows are currently composed. */
    private fun resultIndex(sequence: Long): Int {
        val lists = compose.onAllNodesWithTag(RESULTS_TAG, useUnmergedTree = true).fetchSemanticsNodes()
        if (lists.isEmpty()) return -1
        assertEquals("one search result list", 1, lists.size)
        val indexForKey = lists.single().config.getOrNull(SemanticsProperties.IndexForKey)
            ?: throw AssertionError("search list has no lazy key-index semantics")
        return indexForKey(sequence)
    }

    private fun waitForResultIndex(sequence: Long, index: Int) {
        try {
            compose.waitUntil(5_000) { resultIndex(sequence) == index }
        } catch (e: Throwable) {
            throw AssertionError("expected result $sequence at index $index; actual=${resultIndex(sequence)}; calls=${server.calls()}", e)
        }
        compose.waitForIdle()
    }

    private fun assertResultAbsent(sequence: Long) {
        assertEquals("unexpected result $sequence; calls=${server.calls()}", -1, resultIndex(sequence))
        assertTrue("unexpected visible result $sequence", !hasTag(resultTag(sequence)))
    }

    private fun assertResultOrder(vararg sequences: Long) {
        val positions = sequences.map { sequence ->
            assertTrue("missing result $sequence; calls=${server.calls()}", hasTag(resultTag(sequence)))
            compose.onNodeWithTag(resultTag(sequence), useUnmergedTree = true).fetchSemanticsNode().positionInRoot.y
        }
        assertEquals("search results are not newest first", positions.sorted(), positions)
    }

    /** Verify full lazy order and the actual user's ability to reach every row. */
    private fun assertResults(vararg expected: Pair<Long, String>) {
        expected.forEachIndexed { index, (sequence, text) ->
            waitForResultIndex(sequence, index)
            assertEquals("search results are not newest first", index, resultIndex(sequence))
            resultList().performScrollToIndex(index)
            waitForTag(resultTag(sequence))
            compose.onNodeWithTag(resultTag(sequence), useUnmergedTree = true).assertIsDisplayed()
            assertTrue("result $sequence did not show literal text: ${resultText(sequence)}", resultText(sequence).contains(text))
        }
    }

    private fun assertQueryCleared() {
        val nodes = compose.onAllNodesWithTag(QUERY_TAG, useUnmergedTree = true).fetchSemanticsNodes()
        assertTrue(
            "search query was not cleared",
            nodes.all { it.config.getOrNull(SemanticsProperties.EditableText)?.text.isNullOrEmpty() },
        )
    }

    private fun settleFor(millis: Long = 200) {
        val deadline = System.currentTimeMillis() + millis
        while (System.currentTimeMillis() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(10)
        }
        compose.waitForIdle()
    }

    @Test
    fun opensPlainRoomSearchFromTopBarWithExplicitControls() {
        syncAndShow()
        openSearch()

        assertTrue(hasTag(QUERY_TAG))
        compose.onNodeWithTag(PREFIX_TAG).assertExists()
        compose.onNodeWithTag(PHRASE_TAG).assertExists()
        compose.onNodeWithTag(SUBMIT_TAG).assertExists()
        compose.onNodeWithTag(CLOSE_TAG).assertExists()
        assertTrue("opening search sent a request", searchCalls().isEmpty())
    }

    @Test
    fun searchingUsesExplicitPrefixAndPhraseModesNewestFirst() {
        store(roomId, 1, "prefix cat first")
        store(roomId, 2, "the cat middle")
        store(roomId, 3, "category last")
        store(roomId, 4, "quick brown fox")
        store(roomId, 5, "quick and brown")
        syncAndShow()
        openSearch()

        runSearch("cat", "prefix")
        waitForSearchCalls(1)
        waitForTag(resultTag(3))
        waitForTag(resultTag(2))
        // Visible rows should agree with the lazy ordering. The third may
        // be outside the viewport, so exercise actual scroll and display.
        assertResultOrder(3, 2)
        assertResults(3L to "category last", 2L to "the cat middle", 1L to "prefix cat first")
        assertResultAbsent(4)
        assertResultAbsent(5)
        assertEquals(listOf(searchLog(query = "cat", mode = "prefix")), searchCalls())

        runSearch("quick brown", "phrase", replace = true)
        compose.waitUntil(5_000) {
            searchCalls().size == 2 && hasTag(resultTag(4)) && resultIndex(1) == -1
        }
        assertResults(4L to "quick brown fox")
        assertResultAbsent(5)
        assertResultAbsent(1)
        assertResultAbsent(2)
        assertResultAbsent(3)
        assertEquals(
            listOf(
                searchLog(query = "cat", mode = "prefix"),
                searchLog(query = "quick brown", mode = "phrase"),
            ),
            searchCalls(),
        )
    }

    @Test
    fun loadingThenResultShowsSenderTimeAndLiteralText() {
        val raw = "<img src=x onerror=alert(1)>\nsecond line"
        val target = store(roomId, 1, raw)
        val expectedTime = formatTime(parseMicros(target.createdAt)!!, Locale.getDefault())
        syncAndShow()

        val release = CompletableDeferred<Unit>()
        server.beforeMessageSearch = { _, request -> if (request.query == "img") release.await() }
        openSearch()
        runSearch("img", "prefix")
        waitForSearchCalls(1)
        waitForTag(LOADING_TAG)
        assertTrue("results appeared while search was still loading", !hasTag(resultTag(1)))
        assertTrue("error shown while loading", nodeText(ERROR_TAG).isBlank())

        release.complete(Unit)
        waitForTag(resultTag(1))
        waitForTagGone(LOADING_TAG)
        val text = resultText(1)
        assertTrue("sender missing from result: $text", text.contains("bob"))
        assertTrue("time missing from result: $text", text.contains(expectedTime))
        assertTrue("message text was not shown literally: $text", text.contains(raw))
        assertTrue("error shown with a result", nodeText(ERROR_TAG).isBlank())
    }

    @Test
    fun emptyResultShowsEmptyStatusWithoutError() {
        store(roomId, 1, "unrelated text")
        syncAndShow()
        openSearch()
        runSearch("missing", "prefix")
        waitForSearchCalls(1)
        compose.waitUntil(5_000) {
            nodeText(STATUS_TAG).isNotBlank() && !hasTag(LOADING_TAG)
        }
        compose.waitForIdle()

        assertTrue("empty search left a result", !hasTag(resultTag(1)))
        assertTrue("empty search left an error", nodeText(ERROR_TAG).isBlank())
        assertTrue("loading indicator stayed after an empty page", !hasTag(LOADING_TAG))
    }

    @Test
    fun failedSearchShowsErrorAndRetryUsesSameQuery() {
        store(roomId, 1, "recoverable text")
        syncAndShow()
        server.intercept = { call -> if (call == "messages search $roomId") 503 else null }

        openSearch()
        runSearch("recoverable", "prefix")
        waitForSearchCalls(1)
        compose.waitUntil(5_000) {
            nodeText(ERROR_TAG).isNotBlank() && !hasTag(LOADING_TAG)
        }
        compose.waitForIdle()
        assertTrue("failed search showed a result", !hasTag(resultTag(1)))
        assertTrue("failed search left a loading indicator", !hasTag(LOADING_TAG))

        server.intercept = { _ -> null }
        compose.onNodeWithTag(RETRY_TAG).performClick()
        waitForSearchCalls(2)
        waitForTag(resultTag(1))
        compose.waitUntil(5_000) { nodeText(ERROR_TAG).isBlank() }
        compose.waitForIdle()
        assertEquals(
            listOf(
                searchLog(query = "recoverable", mode = "prefix"),
                searchLog(query = "recoverable", mode = "prefix"),
            ),
            searchCalls(),
        )
    }

    @Test
    fun paginationUsesReturnedCursorAndAppendsResults() {
        store(roomId, 1, "paged one")
        store(roomId, 2, "paged two")
        store(roomId, 3, "paged three")
        syncAndShow()
        server.messageSearchReply = { page ->
            if (page.messages.size > 2) {
                val first = page.messages.take(2)
                MessagePage(first, first.last().sequence.toString())
            } else {
                page
            }
        }

        openSearch()
        runSearch("paged", "prefix")
        waitForSearchCalls(1)
        waitForTag(resultTag(3))
        waitForTag(resultTag(2))
        assertResultOrder(3, 2)
        assertEquals(0, resultIndex(3))
        assertEquals(1, resultIndex(2))
        assertResultAbsent(1)
        assertTrue("more control missing while next_cursor is set", hasEnabledTag(MORE_TAG))

        compose.onNodeWithTag(MORE_TAG).performClick()
        waitForSearchCalls(2)
        assertResults(3L to "paged three", 2L to "paged two", 1L to "paged one")
        assertTrue("more control enabled after the final page", !hasEnabledTag(MORE_TAG))
        assertEquals(
            listOf(
                searchLog(query = "paged", mode = "prefix"),
                searchLog(query = "paged", mode = "prefix", cursor = "2"),
            ),
            searchCalls(),
        )
    }

    @Test
    fun selectingResultLoadsContextHighlightsTargetAndKeepsOlderHistoryReachable() {
        for (n in 1..8) {
            store(roomId, n, if (n == 3) "needle target" else "filler $n")
        }
        syncAndShow()
        openSearch()
        runSearch("needle", "prefix")
        waitForSearchCalls(1)
        waitForTag(resultTag(3))

        compose.onNodeWithTag(resultTag(3)).performClick()
        compose.waitUntil(5_000) {
            server.calls().any { it == "messages $roomId cursor=null after=2" }
        }
        waitForTag(HIGHLIGHTED_TAG)
        compose.waitForIdle()
        compose.onNodeWithTag(HIGHLIGHTED_TAG, useUnmergedTree = true).assertIsDisplayed()
        assertTrue(
            "highlighted message is not the target: ${nodeText(HIGHLIGHTED_TAG)}",
            nodeText(HIGHLIGHTED_TAG).contains("needle target"),
        )

        compose.waitUntil(5_000) {
            server.calls().any { it == "messages $roomId cursor=3 after=null" }
        }
        compose.waitUntil(5_000) {
            runBlocking { database.dao().timeline(roomId)?.oldest == 1L }
        }
        compose.waitForIdle()
        assertTrue("target highlight was lost after loading older history", hasTag(HIGHLIGHTED_TAG))
        assertTrue(nodeText(HIGHLIGHTED_TAG).contains("needle target"))
    }

    @Test
    fun e2eeRoomExposesNoEnabledSearchActionAndSendsNoSearch() = assertSearchUnavailable("e2ee_v1")

    @Test
    fun unknownRoomModeExposesNoEnabledSearchActionAndSendsNoSearch() = assertSearchUnavailable("future_mode")

    private fun assertSearchUnavailable(mode: String) {
        val room = server.rooms.first { it.roomId == roomId }
        server.rooms[server.rooms.indexOf(room)] = room.copy(encryptionMode = mode)
        syncAndShow()

        val actions = compose.onAllNodesWithContentDescription(SEARCH_ACTION).fetchSemanticsNodes()
        assertTrue("$mode exposed an enabled search action", actions.all { isDisabled(it) })
        val queries = compose.onAllNodesWithTag(QUERY_TAG, useUnmergedTree = true).fetchSemanticsNodes()
        assertTrue("$mode exposed an enabled query field", queries.all { isDisabled(it) })
        assertTrue("$mode sent a search request", searchCalls().isEmpty())
    }

    @Test
    fun closingSearchClearsStateAndDropsLateResult() {
        store(roomId, 1, "first found")
        store(roomId, 2, "late result")
        syncAndShow()
        openSearch()
        runSearch("first", "prefix")
        waitForSearchCalls(1)
        waitForTag(resultTag(1))

        val release = CompletableDeferred<Unit>()
        server.beforeMessageSearch = { _, request -> if (request.query == "late") release.await() }
        runSearch("late", "prefix", replace = true)
        waitForSearchCalls(2)
        compose.onNodeWithTag(CLOSE_TAG).performClick()
        compose.waitUntil(5_000) { !hasTag(resultTag(1)) && !hasTag(LOADING_TAG) }
        compose.waitForIdle()
        assertQueryCleared()
        assertTrue("close left status text", nodeText(STATUS_TAG).isBlank())
        assertTrue("close left error text", nodeText(ERROR_TAG).isBlank())

        release.complete(Unit)
        settleFor()
        assertTrue("late result appeared after closing search", !hasTag(resultTag(2)))
        assertTrue("late result appeared after closing search", !hasTag(resultTag(1)))
        assertQueryCleared()
        assertTrue("late status appeared after closing search", nodeText(STATUS_TAG).isBlank())
        assertTrue("late error appeared after closing search", nodeText(ERROR_TAG).isBlank())
    }

    @Test
    fun leavingRoomDropsLateResultAndDoesNotShowItInAnotherRoom() {
        val roomA = roomId
        val roomB = server.addChannel(2, name = "other room")
        store(roomA, 1, "secret filler")
        store(roomA, 2, "secret A found")
        store(roomB, 3, "secret B found")
        sync()

        val release = CompletableDeferred<Unit>()
        server.beforeMessageSearch = { room, request ->
            if (room == roomA && request.query == "secret") release.await()
        }
        val slot = mutableStateOf<Pair<String, TestOwner>?>(null)
        val owners = mutableMapOf<String, TestOwner>()
        fun owner(room: String) = owners.getOrPut(room) { TestOwner() }
        compose.setContent {
            val current = slot.value
            if (current != null) {
                CompositionLocalProvider(LocalViewModelStoreOwner provides current.second) {
                    key(current.first) {
                        ConversationScreen(chat, current.first, onBack = {}, onMembers = {})
                    }
                }
            }
        }

        compose.runOnIdle { slot.value = roomA to owner(roomA) }
        waitForText(ROOM_TITLE)
        openSearch()
        runSearch("secret", "prefix")
        waitForSearchCalls(1, roomA)
        assertTrue("room A search returned before leaving", !hasTag(resultTag(2)))

        compose.runOnIdle { slot.value = roomB to owner(roomB) }
        compose.runOnIdle { owners.remove(roomA)?.viewModelStore?.clear() }
        waitForText("other room")
        openSearch()
        runSearch("secret", "prefix")
        waitForSearchCalls(1, roomB)
        waitForTag(resultTag(1))
        assertTrue("room B result is not B's: ${resultText(1)}", resultText(1).contains("secret B found"))

        release.complete(Unit)
        settleFor()
        assertTrue("late room A result appeared in room B", !hasTag(resultTag(2)))
        assertTrue("room A result replaced room B's: ${resultText(1)}", resultText(1).contains("secret B found"))
    }
}
