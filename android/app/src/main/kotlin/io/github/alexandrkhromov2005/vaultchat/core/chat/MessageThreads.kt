package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.ThreadPage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Replies in one thread page; the Gateway's default (docs/adr/0017-message-threads.md). */
const val THREAD_PAGE_LIMIT = 50

/** Replies held in memory for one open thread. */
const val THREAD_MAX_REPLIES = 200

/** The Gateway's largest accepted page (docs/api/gateway.yaml). */
private const val THREAD_MAX_PAGE = 100

private val THREAD_CURSOR = Regex("^[1-9][0-9]{0,18}$")

/** A checked thread page: its root, a page of replies, and the cursor for older replies. */
data class ThreadPageData(
    val root: MessageEntity,
    val replies: List<MessageEntity>,
    val nextCursor: String,
)

/**
 * A page of replies read from the Gateway. Without [after], replies are newest
 * first before [cursor]; with [after], oldest first after that position. The
 * root and its page belong to [roomId] and to the root [rootId], replies are
 * unique and ordered, and the page is bounded by [limit]. A thread page is
 * never written to the room's contiguous timeline.
 */
internal fun threadPage(
    roomId: String,
    rootId: String,
    cursor: String?,
    after: String?,
    limit: Int,
    page: ThreadPage,
): ThreadPageData {
    if (limit !in 1..THREAD_MAX_PAGE) throw invalid("thread page limit out of range")
    if (!cursor.isNullOrEmpty() && !after.isNullOrEmpty()) throw invalid("thread page has cursor and after")
    val before = cursor?.takeIf { it.isNotEmpty() }?.let { value ->
        if (!THREAD_CURSOR.matches(value)) throw invalid("thread cursor is not canonical")
        value.toLongOrNull() ?: throw invalid("thread cursor is not canonical")
    }
    val following = after?.takeIf { it.isNotEmpty() }?.let { value ->
        if (!THREAD_CURSOR.matches(value)) throw invalid("thread after is not canonical")
        value.toLongOrNull() ?: throw invalid("thread after is not canonical")
    }
    val root = page.root.toEntity(roomId)
    if (root.messageId != rootId) throw invalid("thread root is another message")
    if (root.threadRootId != null) throw invalid("thread root is a reply")
    val replies = page.messages.map { it.toEntity(roomId) }
    if (replies.size > limit) throw invalid("thread page over its limit")
    if (replies.any { it.threadRootId != rootId }) throw invalid("reply of another thread")
    if (replies.any { it.messageId == rootId }) throw invalid("thread page repeats its root")
    if (replies.map { it.messageId }.toSet().size != replies.size) throw invalid("thread page repeats a message")
    if (replies.map { it.sequence }.toSet().size != replies.size) throw invalid("thread page repeats a sequence")
    if (replies.any { it.sequence <= root.sequence }) throw invalid("reply not after its root")
    replies.zipWithNext().forEach { (first, second) ->
        val ordered = if (following != null) second.sequence > first.sequence else second.sequence < first.sequence
        if (!ordered) throw invalid("thread page is not ordered")
    }
    if (following != null && replies.any { it.sequence <= following }) throw invalid("thread page not after its position")
    if (before != null && replies.any { it.sequence >= before }) throw invalid("thread page not before its cursor")
    if (root.replyCount < replies.size) throw invalid("thread root counts fewer replies than its page")
    val lastReply = root.lastReplySequence
    if (root.replyCount == 0L) {
        if (lastReply != null || replies.isNotEmpty()) throw invalid("thread root aggregate without replies")
    } else {
        if (lastReply == null) throw invalid("thread root aggregate without a last reply")
        if (lastReply <= root.sequence) throw invalid("thread last reply not after its root")
        if (replies.any { it.sequence > lastReply }) throw invalid("reply after the root's last reply")
    }
    val next = page.nextCursor
    if (next.isNotEmpty()) {
        if (!THREAD_CURSOR.matches(next)) throw invalid("thread cursor is not canonical")
        val value = next.toLongOrNull() ?: throw invalid("thread cursor is not canonical")
        if (replies.isEmpty()) throw invalid("empty thread page with a cursor")
        if (value != replies.last().sequence) throw invalid("thread cursor is not the last reply")
    }
    return ThreadPageData(root, replies, next)
}

/**
 * The open thread of one room (docs/adr/0017-message-threads.md). It reads
 * pages through the session's request policy and merges them with the stored
 * root and replies, which live events keep up to date. Thread pages are held
 * in memory only; the room's contiguous timeline is written by sync alone.
 *
 * One request runs at a time. Opening another root or closing drops answers
 * still in flight. A failed request keeps the root, cursor and direction it
 * used, so [retry] repeats exactly that request; it never falls back to an
 * ordinary room send. A failed reply keeps its client key and text for
 * [retrySend], but only for the root it was written for.
 */
class MessageThreads(
    private val scope: CoroutineScope,
    private val me: String,
    val roomId: String,
    private val loadPage: suspend (rootId: String, cursor: String?, after: String?, limit: Int) -> ThreadPageData,
    private val sendReply: suspend (rootId: String, clientMessageId: String, text: String) -> MessageEntity,
    private val roomMode: suspend () -> String?,
    private val rootFlow: (rootId: String) -> Flow<MessageEntity?>,
    private val repliesFlow: (rootId: String) -> Flow<List<MessageEntity>>,
    reconnected: Flow<Int> = emptyFlow(),
    private val newId: () -> String = { UUID.randomUUID().toString() },
    private val pageLimit: Int = THREAD_PAGE_LIMIT,
    private val maxReplies: Int = THREAD_MAX_REPLIES,
) {
    init {
        require(pageLimit in 1..THREAD_MAX_PAGE) { "pageLimit must be in 1..$THREAD_MAX_PAGE" }
        require(maxReplies in 1..THREAD_MAX_REPLIES) { "maxReplies must be in 1..$THREAD_MAX_REPLIES" }
    }

    data class State(
        val roomId: String,
        val rootId: String? = null,
        val root: MessageEntity? = null,
        val replies: List<MessageEntity> = emptyList(),
        val nextCursor: String = "",
        /** Whether the stored room currently has the plain mode. */
        val plain: Boolean = false,
        val loading: Boolean = false,
        val loadingOlder: Boolean = false,
        val error: ApiException? = null,
        val composer: String = "",
        val sending: Boolean = false,
        val sendError: ApiException? = null,
    ) {
        /** A tombstoned root stays readable, but takes no new replies. */
        val tombstone: Boolean get() = root?.deletedAt != null

        val canSend: Boolean get() = plain && rootId != null && root != null && root.deletedAt == null && !sending
    }

    private enum class LoadKind { INITIAL, OLDER, REFRESH }

    private data class Failed(val kind: LoadKind, val cursor: String?, val after: String?)

    private data class PendingSend(val rootId: String, val clientMessageId: String, val text: String)

    private val mutableState = MutableStateFlow(State(roomId))
    val state: StateFlow<State> = mutableState.asStateFlow()

    // Replies whose outcome is unknown, by root. A root is never retried under
    // another one, and the key and text stay as they were sent.
    private val pending = ConcurrentHashMap<String, PendingSend>()

    @Volatile
    private var selected: String? = null
    private val generation = AtomicLong()
    private val loadGeneration = AtomicLong()
    private var loadJob: Job? = null
    private var rootJob: Job? = null
    private var repliesJob: Job? = null
    private var sendJob: Job? = null
    private val sendInFlight = AtomicBoolean(false)
    private val disposed = AtomicBoolean(false)

    @Volatile
    private var dismissed = false

    /** Newest reply sequence confirmed by an accepted server initial or forward page. */
    @Volatile
    private var forwardWatermark: Long? = null

    @Volatile
    private var failed: Failed? = null

    private val reconnectJob = scope.launch {
        reconnected.collect { refresh() }
    }

    /** Opens [rootId] of [roomId], cancelling work for any earlier root. */
    fun open(rootId: String) {
        if (!isUuid(rootId) || disposed.get()) return
        if (selected == rootId && mutableState.value.rootId == rootId) return
        invalidate()
        selected = rootId
        dismissed = false
        forwardWatermark = null
        val gen = generation.get()
        val token = loadGeneration.incrementAndGet()
        mutableState.value = State(roomId = roomId, rootId = rootId, loading = true)
        follow(rootId, gen)
        loadJob = scope.launch {
            if (!checkPlain(gen)) return@launch
            perform(LoadKind.INITIAL, cursor = null, after = null, gen = gen, token = token)
        }
    }

    /** Dismisses the thread and drops answers still in flight without ending the room's retries. */
    fun close() {
        invalidate()
        selected = null
        dismissed = true
        forwardWatermark = null
        mutableState.value = State(roomId)
    }

    /** Tears down the controller, cancelling its jobs and dropping pending replies. */
    fun dispose() {
        if (!disposed.compareAndSet(false, true)) return
        invalidate()
        reconnectJob.cancel()
        sendJob?.cancel()
        sendJob = null
        selected = null
        dismissed = false
        forwardWatermark = null
        pending.clear()
        sendInFlight.set(false)
        mutableState.value = State(roomId)
    }

    /** Reads the latest replies again, or the first page of a thread that has none. */
    fun refresh() {
        val current = mutableState.value
        if (selected == null || !current.plain || current.loading || current.loadingOlder) return
        val watermark = forwardWatermark
        if (watermark == null) {
            mutableState.update { it.copy(loading = true, error = null) }
            start(LoadKind.INITIAL, cursor = null, after = null)
        } else {
            mutableState.update { it.copy(loading = true, error = null) }
            start(LoadKind.REFRESH, cursor = null, after = watermark.toString())
        }
    }

    /** Reads the page before the oldest reply loaded so far. */
    fun loadOlder() {
        val current = mutableState.value
        if (selected == null || !current.plain || current.loading || current.loadingOlder) return
        if (current.nextCursor.isEmpty()) return
        mutableState.update { it.copy(loadingOlder = true, error = null) }
        start(LoadKind.OLDER, cursor = current.nextCursor, after = null)
    }

    /** Repeats the failed page request with the root, cursor and direction it used. */
    fun retry() {
        val last = failed ?: return
        if (selected == null) return
        val current = mutableState.value
        if (current.loading || current.loadingOlder) return
        when (last.kind) {
            LoadKind.INITIAL -> {
                mutableState.update { it.copy(loading = true, error = null) }
                start(LoadKind.INITIAL, cursor = null, after = null)
            }
            LoadKind.OLDER -> {
                mutableState.update { it.copy(loadingOlder = true, error = null) }
                start(LoadKind.OLDER, cursor = last.cursor, after = null)
            }
            LoadKind.REFRESH -> {
                mutableState.update { it.copy(loading = true, error = null) }
                start(LoadKind.REFRESH, cursor = null, after = last.after)
            }
        }
    }

    fun onComposerChange(text: String) {
        if (text == mutableState.value.composer) return
        mutableState.update { it.copy(composer = text, sendError = null) }
    }

    /**
     * Sends the composer as a reply to the selected root. A repeat after a
     * failed send keeps its key and text; the root, room mode and selection
     * are checked again before the POST.
     */
    fun send() {
        val current = mutableState.value
        val rootId = selected ?: return
        val gen = generation.get()
        if (sendInFlight.get() || current.sending) return
        if (!current.plain || current.root == null || current.root.deletedAt != null) return
        val text = current.composer
        if (MessageText.check(text) != null) return
        if (!sendInFlight.compareAndSet(false, true)) return
        if (selected != rootId || generation.get() != gen) {
            sendInFlight.set(false)
            return
        }
        val existing = pending[rootId]
        val key = if (existing != null && existing.text == text) {
            existing.clientMessageId
        } else {
            if (existing != null) pending.remove(rootId, existing)
            newId()
        }
        val message = PendingSend(rootId, key, text)
        mutableState.update { if (it.rootId == rootId) it.copy(sending = true, sendError = null) else it }
        sendJob = scope.launch { attempt(message, gen) }
    }

    /** Repeats the failed reply of the selected root with its own key and text. */
    fun retrySend() {
        val rootId = selected ?: return
        val current = mutableState.value
        val gen = generation.get()
        if (sendInFlight.get() || current.sending) return
        val message = pending[rootId] ?: return
        if (!current.plain || current.root == null || current.root.deletedAt != null) return
        if (!sendInFlight.compareAndSet(false, true)) return
        if (selected != rootId || generation.get() != gen) {
            sendInFlight.set(false)
            return
        }
        mutableState.update { if (it.rootId == rootId) it.copy(sending = true, sendError = null) else it }
        sendJob = scope.launch { attempt(message, gen) }
    }

    private fun invalidate() {
        generation.incrementAndGet()
        loadGeneration.incrementAndGet()
        loadJob?.cancel()
        rootJob?.cancel()
        repliesJob?.cancel()
        loadJob = null
        rootJob = null
        repliesJob = null
        failed = null
    }

    private fun follow(rootId: String, gen: Long) {
        rootJob = scope.launch {
            try {
                rootFlow(rootId).collect { root -> if (gen == generation.get()) mergeRoot(rootId, root) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A database failure; the next event or page tries again.
            }
        }
        repliesJob = scope.launch {
            try {
                repliesFlow(rootId).collect { replies -> if (gen == generation.get()) mergeReplies(rootId, replies) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A database failure; the next event or page tries again.
            }
        }
    }

    private fun start(kind: LoadKind, cursor: String?, after: String?) {
        val rootId = selected ?: return
        val gen = generation.get()
        val token = loadGeneration.incrementAndGet()
        failed = null
        loadJob?.cancel()
        loadJob = scope.launch {
            if (gen != generation.get() || selected != rootId) return@launch
            if (!checkPlain(gen)) return@launch
            perform(kind, cursor, after, gen, token)
        }
    }

    private suspend fun perform(kind: LoadKind, cursor: String?, after: String?, gen: Long, token: Long) {
        val rootId = selected ?: return
        if (gen != generation.get() || token != loadGeneration.get()) return
        var requestAfter = after
        try {
            while (true) {
                val page = loadPage(rootId, cursor, requestAfter, pageLimit)
                if (gen != generation.get() || token != loadGeneration.get() || selected != rootId) return
                val more = kind == LoadKind.REFRESH && hasMoreForward(page)
                applyPage(kind, rootId, page, more)
                if (!more) break
                requestAfter = page.nextCursor
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            if (gen != generation.get() || token != loadGeneration.get() || selected != rootId) return
            if (e.status == 404) {
                inaccessible(e)
            } else {
                failed = Failed(kind, cursor, requestAfter)
                mutableState.update { current ->
                    if (current.rootId != rootId) current else current.copy(
                        loading = false,
                        loadingOlder = false,
                        error = e,
                    )
                }
            }
        } catch (e: Exception) {
            if (gen != generation.get() || token != loadGeneration.get() || selected != rootId) return
            val failure = localFailure(e)
            failed = Failed(kind, cursor, requestAfter)
            mutableState.update { current ->
                if (current.rootId != rootId) current else current.copy(
                    loading = false,
                    loadingOlder = false,
                    error = failure,
                )
            }
        }
    }

    private fun hasMoreForward(page: ThreadPageData): Boolean {
        if (page.nextCursor.isEmpty()) return false
        val next = page.nextCursor.toLongOrNull() ?: return false
        val lastReply = page.root.lastReplySequence ?: return false
        return next < lastReply
    }

    private fun applyPage(kind: LoadKind, rootId: String, page: ThreadPageData, more: Boolean) {
        if (page.root.messageId != rootId || page.root.roomId != roomId) return
        if (mutableState.value.rootId != rootId) return
        if (kind != LoadKind.OLDER) {
            val confirmed = page.replies.maxOfOrNull { it.sequence }
            if (confirmed != null) {
                val watermark = forwardWatermark
                if (watermark == null || confirmed > watermark) forwardWatermark = confirmed
            }
        }
        mutableState.update { current ->
            if (current.rootId != rootId) {
                current
            } else {
                current.copy(
                    root = strongerRoot(current.root, page.root),
                    replies = mergeReplyLists(current.replies, page.replies),
                    nextCursor = if (kind == LoadKind.REFRESH) current.nextCursor else page.nextCursor,
                    plain = true,
                    loading = if (kind == LoadKind.OLDER) current.loading else more,
                    loadingOlder = if (kind == LoadKind.OLDER) more else false,
                    error = null,
                )
            }
        }
        failed = null
    }

    private fun mergeRoot(rootId: String, root: MessageEntity?) {
        if (root == null) return
        if (root.roomId != roomId || root.messageId != rootId || root.threadRootId != null) return
        mutableState.update { current ->
            if (current.rootId != rootId) current else current.copy(root = strongerRoot(current.root, root))
        }
    }

    private fun mergeReplies(rootId: String, replies: List<MessageEntity>) {
        val valid = replies.filter { it.roomId == roomId && it.threadRootId == rootId }
        mutableState.update { current ->
            if (current.rootId != rootId) current else current.copy(replies = mergeReplyLists(current.replies, valid))
        }
    }

    /**
     * The root aggregate with the most replies (equal counts carry the same
     * aggregate) and independently the newest revision. A tombstone is never
     * cleared.
     */
    private fun strongerRoot(existing: MessageEntity?, incoming: MessageEntity?): MessageEntity? {
        if (existing == null) return incoming
        if (incoming == null) return existing
        val aggregate = when {
            incoming.replyCount > existing.replyCount -> incoming
            existing.replyCount > incoming.replyCount -> existing
            (incoming.lastReplySequence ?: -1) > (existing.lastReplySequence ?: -1) -> incoming
            else -> existing
        }
        val newer = if (incoming.revision > existing.revision) incoming else existing
        return newer.copy(
            replyCount = aggregate.replyCount,
            lastReplySequence = aggregate.lastReplySequence,
            lastReplyAt = aggregate.lastReplyAt,
            revision = maxOf(existing.revision, incoming.revision),
            deletedAt = existing.deletedAt ?: incoming.deletedAt,
        )
    }

    private fun mergeReplyLists(existing: List<MessageEntity>, incoming: List<MessageEntity>): List<MessageEntity> {
        val byId = LinkedHashMap<String, MessageEntity>()
        (existing + incoming).forEach { message ->
            val previous = byId[message.messageId]
            byId[message.messageId] = if (previous == null) message else newerRevision(previous, message)
        }
        return byId.values.sortedBy { it.sequence }.takeLast(maxReplies)
    }

    /** Content follows the newer revision; a deletion is never cleared. */
    private fun newerRevision(existing: MessageEntity, incoming: MessageEntity): MessageEntity {
        val newer = if (incoming.revision > existing.revision) incoming else existing
        return newer.copy(
            revision = maxOf(existing.revision, incoming.revision),
            deletedAt = existing.deletedAt ?: incoming.deletedAt,
        )
    }

    private suspend fun checkPlain(gen: Long): Boolean {
        val mode = try {
            roomMode()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (gen == generation.get()) inaccessible(localFailure(e))
            return false
        }
        if (gen != generation.get()) return false
        return when (mode) {
            "plain" -> {
                mutableState.update { if (it.rootId == null) it else it.copy(plain = true) }
                true
            }
            null -> {
                inaccessible(ApiException(404, "not_found", "room is not available"))
                false
            }
            else -> {
                inaccessible(ApiException(409, "failed_precondition", "threads need a plain room"))
                false
            }
        }
    }

    private suspend fun attempt(message: PendingSend, gen: Long) {
        try {
            if (gen != generation.get() || selected != message.rootId) return
            if (!sendAllowed(message.rootId, gen)) return
            val reply = sendReply(message.rootId, message.clientMessageId, message.text)
            if (reply.roomId != roomId || reply.threadRootId != message.rootId) {
                throw invalid("answer is not a reply to this thread")
            }
            pending.remove(message.rootId, message)
            if (gen != generation.get() || selected != message.rootId) return
            mutableState.update { current ->
                if (current.rootId != message.rootId) {
                    current
                } else {
                    current.copy(
                        sending = false,
                        sendError = null,
                        composer = if (current.composer == message.text) "" else current.composer,
                        replies = mergeReplyLists(current.replies, listOf(reply)),
                    )
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            if (e.status == 404) {
                pending.remove(message.rootId, message)
                if (gen == generation.get()) inaccessible(e)
            } else {
                if (!disposed.get() && (selected != null || dismissed)) pending[message.rootId] = message
                if (gen == generation.get()) {
                    mutableState.update { current ->
                        if (current.rootId != message.rootId) current else current.copy(sending = false, sendError = e)
                    }
                }
            }
        } catch (e: Exception) {
            val failure = localFailure(e)
            if (!disposed.get() && (selected != null || dismissed)) pending[message.rootId] = message
            if (gen == generation.get()) {
                mutableState.update { current ->
                    if (current.rootId != message.rootId) current else current.copy(sending = false, sendError = failure)
                }
            }
        } finally {
            sendInFlight.set(false)
            if (gen == generation.get()) {
                mutableState.update { current ->
                    if (current.rootId == message.rootId && current.sending) current.copy(sending = false) else current
                }
            }
        }
    }

    /** Re-checks the stored room and the selection immediately before the POST. */
    private suspend fun sendAllowed(rootId: String, gen: Long): Boolean {
        if (gen != generation.get() || selected != rootId) return false
        val current = mutableState.value
        if (!current.plain || current.root == null || current.root.deletedAt != null) return false
        val mode = try {
            roomMode()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (gen == generation.get()) {
                mutableState.update {
                    if (it.rootId == rootId) it.copy(sending = false, sendError = localFailure(e)) else it
                }
            }
            return false
        }
        if (gen != generation.get() || selected != rootId) return false
        val latest = mutableState.value
        if (!latest.plain || latest.root == null || latest.root.deletedAt != null) return false
        return when (mode) {
            "plain" -> true
            null -> {
                inaccessible(ApiException(404, "not_found", "room is not available"))
                false
            }
            else -> {
                mutableState.update {
                    if (it.rootId == rootId) {
                        it.copy(
                            plain = false,
                            sending = false,
                            sendError = ApiException(409, "failed_precondition", "threads need a plain room"),
                        )
                    } else {
                        it
                    }
                }
                false
            }
        }
    }

    private fun inaccessible(error: ApiException) {
        invalidate()
        sendJob?.cancel()
        sendJob = null
        selected = null
        dismissed = false
        forwardWatermark = null
        pending.clear()
        mutableState.value = State(roomId = roomId, error = error)
    }

    private fun localFailure(e: Exception): ApiException =
        ApiException(0, ApiException.LOCAL, "local failure", cause = e)
}
