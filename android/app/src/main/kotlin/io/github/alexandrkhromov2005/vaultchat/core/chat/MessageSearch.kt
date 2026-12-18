package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageItem
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** A validated page of message search results, newest first (docs/chat/messages.md). */
data class MessageSearchPage(val messages: List<MessageEntity>, val nextCursor: String)

/**
 * The message search of one open room (docs/android/search.md). One request
 * runs at a time; a new query, mode change, close or cancelled scope
 * invalidates and drops older answers. Results are held in memory only and are
 * never written to the timeline.
 */
class MessageSearch(
    private val scope: CoroutineScope,
    private val me: String,
    private val search: suspend (roomId: String, query: String, mode: String, cursor: String) -> MessageSearchPage,
    private val storedNames: suspend (List<String>) -> Map<String, String?>,
    private val loadNames: suspend (List<String>) -> Map<String, String?> = storedNames,
) {
    enum class Mode(val wire: String) { PREFIX("prefix"), PHRASE("phrase") }

    data class State(
        val open: Boolean = false,
        val query: String = "",
        val mode: Mode = Mode.PREFIX,
        val searching: Boolean = false,
        val results: List<MessageItem> = emptyList(),
        val nextCursor: String = "",
        val error: ApiException? = null,
        val empty: Boolean = false,
    )

    private data class Failed(val query: String, val mode: Mode, val cursor: String, val append: Boolean)

    private val mutableState = MutableStateFlow(State())
    val state: StateFlow<State> = mutableState.asStateFlow()

    private var roomId: String? = null
    private var generation = 0L
    private var job: Job? = null
    private var failed: Failed? = null

    /** Opens an empty search panel for [roomId], cancelling work for any earlier room. */
    fun open(roomId: String) {
        invalidate()
        this.roomId = roomId
        mutableState.value = State(open = true)
    }

    /** Clears the panel and drops any answer still in flight. */
    fun close() {
        invalidate()
        mutableState.value = State()
    }

    fun onQueryChange(text: String) {
        if (!mutableState.value.open || text == mutableState.value.query) return
        invalidate()
        mutableState.update {
            it.copy(query = text, searching = false, results = emptyList(), nextCursor = "", error = null, empty = false)
        }
    }

    fun onModeChange(mode: Mode) {
        if (!mutableState.value.open || mode == mutableState.value.mode) return
        invalidate()
        mutableState.update {
            it.copy(mode = mode, searching = false, results = emptyList(), nextCursor = "", error = null, empty = false)
        }
    }

    fun submit() {
        val current = mutableState.value
        if (!current.open) return
        val query = current.query.trim()
        if (query.isEmpty() || roomId == null) return
        run(query, current.mode, cursor = "", append = false)
    }

    /** Repeats the failed request with the same query, mode and cursor. */
    fun retry() {
        val last = failed ?: return
        if (!mutableState.value.open || roomId == null) return
        run(last.query, last.mode, last.cursor, last.append)
    }

    /** Reads the next page with the query, mode and cursor captured now. */
    fun loadMore() {
        val current = mutableState.value
        if (!current.open || current.searching || current.nextCursor.isEmpty() || roomId == null) return
        run(current.query.trim(), current.mode, current.nextCursor, append = true)
    }

    private fun invalidate() {
        generation++
        job?.cancel()
        job = null
        failed = null
    }

    private fun run(query: String, mode: Mode, cursor: String, append: Boolean) {
        val room = roomId ?: return
        val token = ++generation
        job?.cancel()
        failed = null
        mutableState.update { current ->
            if (append) {
                current.copy(searching = true, error = null)
            } else {
                current.copy(
                    query = query,
                    mode = mode,
                    searching = true,
                    results = emptyList(),
                    nextCursor = "",
                    error = null,
                    empty = false,
                )
            }
        }
        job = scope.launch {
            try {
                val page = search(room, query, mode.wire, cursor)
                if (token != generation) return@launch
                val ids = page.messages.map { it.senderId }.filter { it != me }.distinct()
                val names = if (ids.isEmpty()) emptyMap() else storedNames(ids)
                if (token != generation) return@launch
                val items = page.messages.map { item(it, names) }
                applyPage(token, append, page, items)
                val missing = ids.filter { it !in names }
                if (missing.isNotEmpty()) {
                    val loaded = try {
                        loadNames(missing)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        emptyMap()
                    }
                    if (token != generation) return@launch
                    if (loaded.isNotEmpty()) {
                        mutableState.update { current ->
                            current.copy(
                                results = current.results.map { existing ->
                                    val id = existing.message.senderId
                                    if (loaded.containsKey(id)) {
                                        existing.copy(senderName = loaded[id], senderKnown = true)
                                    } else {
                                        existing
                                    }
                                },
                            )
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: ApiException) {
                fail(token, query, mode, cursor, append, e)
            } catch (e: Exception) {
                fail(token, query, mode, cursor, append, ApiException(0, ApiException.LOCAL, "local failure", cause = e))
            }
        }
    }

    private fun applyPage(token: Long, append: Boolean, page: MessageSearchPage, items: List<MessageItem>) {
        if (token != generation) return
        failed = null
        mutableState.update { current ->
            val combined = if (append) current.results + items else items
            current.copy(
                searching = false,
                results = combined,
                nextCursor = page.nextCursor,
                error = null,
                empty = combined.isEmpty(),
            )
        }
    }

    private fun fail(token: Long, query: String, mode: Mode, cursor: String, append: Boolean, error: ApiException) {
        if (token != generation) return
        failed = Failed(query, mode, cursor, append)
        mutableState.update { current ->
            current.copy(searching = false, error = error, empty = false)
        }
    }

    private fun item(message: MessageEntity, names: Map<String, String?>): MessageItem = MessageItem(
        message,
        senderName = names[message.senderId],
        senderKnown = message.senderId == me || names.containsKey(message.senderId),
    )
}
