package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDao
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ProfileEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomEntity
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.EditMessageRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.GatewayApi
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageSearchRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.RoomDto
import io.github.alexandrkhromov2005.vaultchat.core.net.SendMessageRequest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import retrofit2.Response
import java.util.concurrent.ConcurrentHashMap

/** Sends a request for the signed-in session and returns its body. */
interface ChatRequests {
    suspend fun <T : Any> send(request: suspend GatewayApi.(authorization: String) -> Response<T>): T

    /** Like [send], for file content, with the Gateway's transfer budget (Gateway.transferApi). */
    suspend fun <T : Any> transfer(request: suspend GatewayApi.(authorization: String) -> Response<T>): T = send(request)
}

/** The state of synchronisation, for the connection indicator. */
data class SyncStatus(val running: Boolean, val failure: ApiException?)

/**
 * Brings the chat database up to date with the Gateway and applies live
 * events (docs/android/sync.md).
 *
 * Changes to the room list are serialised by [listLock], so that a room an
 * event adds while a listing is under way is not deleted as unlisted.
 * Background work loads or catches up each room under its own lock, which
 * only saves duplicate requests; opening a room and older pages take none,
 * since the database keeps the block contiguous whatever arrives first. Refreshes that live events
 * ask for are coalesced per room.
 *
 * Requests run at most [CONCURRENT_REQUESTS] at a time and pause together
 * after a 429. Background work also waits for [RequestBudget], which keeps
 * sync below the Gateway's limit per user; requests the user waits for,
 * opening a room and reading older history, do not wait for it, and
 * profiles leave a reserve for everything else. Rooms that events add are
 * read outside the event loop and outside [listLock], so that waiting for
 * the budget holds up neither live events nor the room list.
 */
class ChatSync(
    private val dao: ChatDao,
    private val me: String,
    private val requests: ChatRequests,
    private val scope: CoroutineScope,
    /** A monotonic clock in milliseconds, for rate-limit pauses. */
    clock: () -> Long,
    val limits: Limits = Limits(),
    /** The rate-limit pause, shared with sending. */
    val gate: RateGate = RateGate(clock),
) {
    /** Page sizes and budgets of docs/android/sync.md. */
    data class Limits(
        val roomPage: Int = 100,
        val roomPages: Int = 50,
        val preloadedRooms: Int = 10,
        val history: Int = 50,
        val catchUp: Int = 100,
        val catchUpPages: Int = 10,
        /** Half of the Gateway's default per-user limit (120/min, burst 30). */
        val requestsPerMinute: Int = 60,
        val burst: Int = 15,
        /** Tokens that profile requests leave to the rest of sync. */
        val profileReserve: Int = 5,
        /** Unlisted rooms with unsent messages that one sync asks the server about. */
        val unlistedChecks: Int = 10,
    )

    /**
     * Whether the user waits for a request; otherwise whether it keeps the
     * stored data correct, or only fills in names.
     */
    internal enum class Priority { USER, BACKGROUND, PROFILE }

    /** A refresh of a room that live events asked for; see [scheduleRefresh]. */
    private class PendingRefresh(var readThrough: Long?) {
        var again = false
    }

    private val listLock = Mutex()
    private val syncLock = Mutex()
    private val roomLocks = ConcurrentHashMap<String, Mutex>()
    private val connections = Semaphore(CONCURRENT_REQUESTS)
    private val rate = RequestBudget(limits.requestsPerMinute, limits.burst, clock)
    private val pending = HashMap<String, PendingRefresh>()

    /** A room being added after events; see [addRoom]. */
    private class PendingAdd(var readThrough: Long?) {
        var again = false
    }

    private val adding = HashMap<String, PendingAdd>()

    // How often the user has left each room; a room read from the server
    // before the user left it is not stored afterwards.
    private val departures = ConcurrentHashMap<String, Long>()
    private val profilesInFlight: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val profilesReading = MutableStateFlow(0)

    // How often each room's roster has changed by an event or by the user;
    // a roster read meanwhile is read again (Membership.loadRoster).
    private val rosterChanges = ConcurrentHashMap<String, Long>()

    private val mutableStatus = MutableStateFlow(SyncStatus(running = false, failure = null))
    val status: StateFlow<SyncStatus> = mutableStatus.asStateFlow()

    private val mutableCompleted = MutableStateFlow(0)

    /** How many syncs have succeeded; events missed before a sync are recovered only by reading again. */
    val completed: StateFlow<Int> = mutableCompleted.asStateFlow()

    // A request during a sync runs one more sync after it.
    private val syncRequests = Channel<Unit>(Channel.CONFLATED)

    // Events are applied in the order they arrived. The buffer is far larger
    // than the Gateway's own per-connection queue; if it still overflows, the
    // events are recovered by a sync.
    private val events = Channel<Frame>(EVENT_BUFFER)

    // Reaction events that changed nothing, oldest first; events for stored
    // messages are replayed and dropped at once, the others wait for their
    // message's page. The oldest go when there are more than MISSED_REACTIONS.
    private val missedReactions = ArrayDeque<Frame.ReactionUpdated>()

    // The same for `message.updated` events (ADR 0016), as stored messages,
    // and at most MISSED_UPDATES of them.
    private val missedUpdates = ArrayDeque<MessageEntity>()

    private val mutableChanges =
        MutableSharedFlow<String>(extraBufferCapacity = CHANGES_BUFFER, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    /**
     * Rooms where an event edited or deleted a stored message, or the user
     * deleted one, as it happens, so that notifications follow.
     */
    val changes: SharedFlow<String> = mutableChanges.asSharedFlow()

    init {
        scope.launch { for (request in syncRequests) runSync() }
        scope.launch {
            for (event in events) {
                try {
                    apply(event)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // The event is lost; a sync recovers it.
                    requestSync()
                }
            }
        }
    }

    /** Asks for a full sync; requests during a sync coalesce into one more. */
    fun requestSync() {
        syncRequests.trySend(Unit)
    }

    /** Queues a live event from the WebSocket. */
    fun onEvent(frame: Frame) {
        if (events.trySend(frame).isFailure) requestSync()
    }

    /**
     * Applies a message the server has just stored for this user, like a
     * live one: it extends the room, or a gap starts a catch-up.
     */
    suspend fun receive(entity: MessageEntity) {
        applyCreated(entity.roomId, entity)
    }

    /**
     * Loads a room that is being opened, or catches it up. It does not wait
     * for background work on the same room: the database keeps the block
     * contiguous whichever answer comes first, and the user is waiting.
     */
    suspend fun openRoom(roomId: String) {
        loadOrCatchUp(roomId, Priority.USER, readThrough = null)
    }

    /**
     * Searches plaintext message text in a plain room, newest first, one page
     * at a time (docs/chat/messages.md, docs/android/search.md).
     */
    suspend fun searchMessages(roomId: String, query: String, mode: String, cursor: String): MessageSearchPage {
        val body = MessageSearchRequest(query = query, mode = mode, cursor = cursor, limit = SEARCH_PAGE_LIMIT)
        val page = request(Priority.USER) { authorization ->
            this.searchMessages(authorization, roomId, body)
        }
        return searchPage(roomId, cursor, SEARCH_PAGE_LIMIT, page)
    }

    /**
     * Reads one page of a thread's replies and checks that it belongs to
     * [roomId] and [rootId] (docs/adr/0017-message-threads.md). The page is
     * held by the caller and is never written to the room's timeline: replies
     * reach the contiguous block only through history, catch-up or a live
     * message, as ordinary messages.
     */
    suspend fun readThread(
        roomId: String,
        rootId: String,
        cursor: String?,
        after: String?,
        limit: Int = THREAD_PAGE_LIMIT,
    ): ThreadPageData {
        val page = request(Priority.USER) {
            listReplies(it, roomId, rootId, cursor = cursor, after = after, limit = limit)
        }
        return threadPage(roomId, rootId, cursor, after, limit, page)
    }

    /**
     * Sends a reply to [rootId] through the ordinary message endpoint, then
     * feeds the accepted message into the room's normal pipeline so that a
     * catch-up still sees every sequence. The echo must be this reply to this
     * root; an ordinary message is rejected rather than shown as a reply.
     */
    suspend fun sendThreadReply(
        roomId: String,
        rootId: String,
        clientMessageId: String,
        text: String,
    ): MessageEntity {
        val room = dao.room(roomId) ?: throw ApiException(404, "not_found", "room is not available")
        if (room.encryptionMode != "plain") {
            throw ApiException(409, "failed_precondition", "threads need a plain room")
        }
        val body = SendMessageRequest(clientMessageId, text, threadRootId = rootId)
        val answer = request(Priority.USER) { sendMessage(it, roomId, body) }
        val reply = answer.toEntity(roomId)
        if (reply.threadRootId != rootId) throw invalid("answer is not a reply to this thread")
        if (reply.senderId != me || reply.clientMessageId != clientMessageId || reply.text != text) {
            throw invalid("not the sent reply")
        }
        receive(reply)
        return reply
    }

    /**
     * Replaces the stored block with the context page starting at [target]
     * (`after = target - 1`), keeping older history reachable at
     * `cursor = target` and catch-up continuing after the newest returned
     * message.
     */
    suspend fun openContext(roomId: String, target: Long): Boolean {
        if (target < 1) return false
        val page = forRoom(roomId) {
            request(Priority.USER) {
                messages(it, roomId, cursor = null, after = (target - 1).toString(), limit = limits.history)
            }
        } ?: return false
        val (messages, _) = catchUpPage(roomId, target - 1, limits.history, page)
        if (messages.isEmpty() || messages.first().sequence != target) return false
        val applied = dao.applyContext(roomId, target, messages)
        replayHeld(roomId)
        if (applied) loadSenders(roomId)
        return applied
    }

    /**
     * Reads the page before the oldest stored message of a loaded room.
     * Returns whether the start of the room has been reached.
     */
    suspend fun loadOlder(roomId: String): Boolean {
        val block = dao.timeline(roomId) ?: return true
        if (!block.hasOlder) return true
        val page = forRoom(roomId) {
            request(Priority.USER) { messages(it, roomId, cursor = block.oldest.toString(), after = null, limit = limits.history) }
        } ?: return true
        val messages = historyPage(roomId, block.oldest, limits.history, page)
        if (messages.isEmpty()) return true
        dao.applyOlder(roomId, messages)
        replayHeld(roomId)
        loadSenders(roomId)
        return dao.timeline(roomId)?.hasOlder != true
    }

    /**
     * Puts ([reacted]) or removes one of the user's reactions to a stored
     * message of a plain room and stores the answer.
     */
    suspend fun setReaction(roomId: String, messageId: String, reaction: String, reacted: Boolean) {
        val answer = forRoom(roomId) {
            request(Priority.USER) {
                if (reacted) putReaction(it, roomId, messageId, reaction) else deleteReaction(it, roomId, messageId, reaction)
            }
        } ?: return
        if (answer.messageId != messageId || answer.reactionsVersion < 0) throw invalid("reactions of another message")
        // An answer may be older than events applied meanwhile; the version decides.
        dao.applyReactions(roomId, messageId, Reactions.encode(Reactions.known(answer.reactions)), answer.reactionsVersion)
    }

    /**
     * Rereads the latest page of a loaded room for reaction changes that no
     * event brought, such as those made while the connection was down:
     * reactions have no sequence for a catch-up to find. Older stored
     * messages keep what they have until an event or a page brings more.
     */
    suspend fun refreshReactions(roomId: String) {
        if (dao.timeline(roomId) == null) return
        val page = forRoom(roomId) {
            request(Priority.USER) { messages(it, roomId, cursor = null, after = null, limit = limits.history) }
        } ?: return
        // Edits and deletions have no sequence either (ADR 0016).
        for (message in historyPage(roomId, null, limits.history, page)) dao.applyChangedMessage(message)
    }

    /**
     * Replaces the text of the user's stored message of a plain room, from
     * the [revision] the user saw (ADR 0016), and stores the answer. Returns
     * the message as stored then, or null when the room is gone. Not queued:
     * a failure reaches the caller, who still has the text.
     */
    suspend fun editMessage(roomId: String, messageId: String, text: String, revision: Long): MessageEntity? {
        val answer = forRoom(roomId) {
            request(Priority.USER) { this.editMessage(it, roomId, messageId, EditMessageRequest(text, revision)) }
        } ?: return null
        return storeAnswer(roomId, messageId, answer.toEntity(roomId))
    }

    /**
     * Deletes a stored message of a plain room for everyone and stores the
     * tombstone; null when the room is gone. A repeat answers the tombstone.
     */
    suspend fun deleteMessage(roomId: String, messageId: String): MessageEntity? {
        val answer = forRoom(roomId) {
            request(Priority.USER) { this.deleteMessage(it, roomId, messageId) }
        } ?: return null
        val tombstone = answer.toEntity(roomId)
        if (!tombstone.deleted) throw invalid("deletion answered without a tombstone")
        // The message may be another member's that a notification shows.
        return storeAnswer(roomId, messageId, tombstone).also { mutableChanges.tryEmit(roomId) }
    }

    // An answer may be older than events applied meanwhile; the revision decides.
    private suspend fun storeAnswer(roomId: String, messageId: String, answer: MessageEntity): MessageEntity {
        if (answer.messageId != messageId) throw invalid("answer for another message")
        dao.applyChangedMessage(answer)
        return dao.message(roomId, messageId) ?: answer
    }

    /**
     * Reads the stored message at [sequence] again, such as after a conflict,
     * and stores it by its revision; returns it as stored then, or null when
     * the room is gone.
     */
    suspend fun rereadMessage(roomId: String, sequence: Long, messageId: String): MessageEntity? {
        if (sequence < 1) throw invalid("sequence below 1")
        val after = sequence - 1
        val page = forRoom(roomId) {
            request(Priority.USER) { messages(it, roomId, cursor = null, after = after.toString(), limit = 1) }
        } ?: return null
        val message = catchUpPage(roomId, after, 1, page).first.singleOrNull() ?: throw invalid("message missing")
        return storeAnswer(roomId, messageId, message)
    }

    /** Marks the room as read up to its newest stored message. */
    suspend fun markRead(roomId: String) {
        dao.timeline(roomId)?.let { dao.markRead(roomId, it.newest) }
    }

    /** Runs a full sync now, after any sync under way; returns its failure. */
    suspend fun syncNow(): ApiException? = runSync()

    private suspend fun runSync(): ApiException? = syncLock.withLock {
        mutableStatus.value = SyncStatus(running = true, failure = null)
        val failure = try {
            sync()
            null
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            e
        } catch (e: Exception) {
            // A database failure must not end the sync loop; the next
            // request tries again.
            ApiException(0, ApiException.LOCAL, "local failure", cause = e)
        }
        mutableStatus.value = SyncStatus(running = false, failure = failure)
        if (failure == null) mutableCompleted.value++
        if (failure?.status == 429) {
            scope.launch {
                delay(gate.remaining())
                requestSync()
            }
        }
        failure
    }

    private suspend fun sync() {
        val (listed, complete) = listLock.withLock {
            val (rooms, complete) = listRooms()
            val entities = rooms.map { it.toEntity(me, activity = 0) }
            dao.storeRoomList(entities, complete)
            entities to complete
        }
        loadProfiles(listed.mapNotNull { it.peerId })
        if (complete) confirmUnlisted(listed.mapTo(HashSet()) { it.roomId })

        val timelines = dao.timelines().associateBy { it.roomId }
        val stale = listed.filter { room ->
            timelines[room.roomId] != null && room.lastMessageAt != null &&
                room.lastMessageAt > (dao.newestMessageTime(room.roomId) ?: Long.MIN_VALUE)
        }
        val unloaded = listed.filter { timelines[it.roomId] == null }.take(limits.preloadedRooms)
        // A few rooms at a time, so that the others do not hold their locks
        // while they wait for the budget.
        val running = Semaphore(CONCURRENT_ROOMS)
        coroutineScope {
            (stale + unloaded).forEach { room ->
                launch { running.withPermit { refreshRoom(room.roomId, Priority.BACKGROUND, readThrough = null) } }
            }
        }
    }

    /**
     * Reads the room list. A listing over several pages reads the first page
     * again at the end: rooms with new activity move to the top and are not
     * repeated on later pages. Returns the rooms and whether the list is
     * complete.
     */
    private suspend fun listRooms(): Pair<List<RoomDto>, Boolean> {
        val rooms = LinkedHashMap<String, RoomDto>()
        var cursor: String? = null
        var pages = 0
        do {
            val page = request(Priority.BACKGROUND) { rooms(it, cursor, limits.roomPage) }
            if (page.rooms.size > limits.roomPage) throw invalid("room page over its limit")
            page.rooms.forEach { rooms.putIfAbsent(it.roomId, it) }
            cursor = page.nextCursor.ifEmpty { null }
            pages++
        } while (cursor != null && pages < limits.roomPages)
        if (pages == 1) return rooms.values.toList() to true
        val first = request(Priority.BACKGROUND) { rooms(it, null, limits.roomPage) }.rooms
        val moved = first.associateBy { it.roomId }
        val merged = first + rooms.values.filter { it.roomId !in moved }
        return merged to (cursor == null)
    }

    /**
     * Asks the server about unlisted rooms that a complete listing did not
     * delete because they hold unsent messages: a listing may miss a room that
     * moved meanwhile, and the queue exists only here. A 404 deletes the room;
     * other failures leave it to the next sync. At most [Limits.unlistedChecks]
     * rooms per sync, one at a time; a room that exists is listed again by a
     * later sync and drops out, so the others get their turn.
     */
    private suspend fun confirmUnlisted(listed: Set<String>) {
        val unlisted = dao.roomsWithUnsent().filter { it !in listed && dao.room(it) != null }
        for (roomId in unlisted.take(limits.unlistedChecks)) {
            try {
                forRoom(roomId) { request(Priority.BACKGROUND) { room(it, roomId) } }
            } catch (e: ApiException) {
                // Unknown for now; the room and its queue stay.
            }
        }
    }

    /** Applies one live event. */
    private suspend fun apply(frame: Frame) {
        when (frame) {
            is Frame.MessageCreated -> {
                val message = try {
                    frame.message.toEntity(frame.roomId)
                } catch (e: ApiException) {
                    return
                }
                applyCreated(frame.roomId, message)
            }
            is Frame.MemberAdded -> when {
                frame.userId == me -> addRoom(frame.roomId, readThrough = null)
                isUuid(frame.userId) -> {
                    rosterChanged(frame.roomId)
                    dao.addMember(frame.roomId, frame.userId)
                }
            }
            is Frame.MemberGone -> when {
                frame.userId == me -> forget(frame.roomId)
                isUuid(frame.userId) -> {
                    rosterChanged(frame.roomId)
                    dao.removeMember(frame.roomId, frame.userId)
                }
            }
            is Frame.ReactionUpdated -> applyReaction(frame)
            is Frame.MessageUpdated -> applyUpdate(frame)
            is Frame.Ready -> Unit
            is Frame.CallEvent -> Unit
        }
    }

    /**
     * Applies a reaction event. One that changes nothing is held: it may be
     * for a message that a page read before the event is about to store
     * without it, and is then applied after that page (docs/android/sync.md).
     */
    private suspend fun applyReaction(event: Frame.ReactionUpdated) {
        if (dao.applyReactionEvent(event, me)) return
        synchronized(missedReactions) {
            missedReactions.addLast(event)
            while (missedReactions.size > MISSED_REACTIONS) missedReactions.removeFirst()
        }
        // A message stored since the attempt above gets the event now; replay
        // also drops an event for a stored message that changes nothing.
        replayHeld(event.roomId)
    }

    /**
     * Applies a `message.updated` event by its revision. One that changes
     * nothing is held like a reaction event: its message may be on a page in
     * flight that was read before the change.
     */
    private suspend fun applyUpdate(event: Frame.MessageUpdated) {
        val message = try {
            event.message.toEntity(event.roomId)
        } catch (e: ApiException) {
            return
        }
        // Every change has a revision; a copy without one changes nothing.
        if (message.revision < 1) return
        if (dao.applyMessageUpdate(message)) {
            mutableChanges.tryEmit(event.roomId)
            return
        }
        synchronized(missedUpdates) {
            missedUpdates.addLast(message)
            while (missedUpdates.size > MISSED_UPDATES) missedUpdates.removeFirst()
        }
        replayHeld(event.roomId)
    }

    /**
     * Applies and drops the held events of messages of [roomId] that are
     * stored now, in the order they came: changes of content first, so that a
     * deletion leaves no reactions whichever came first.
     */
    private suspend fun replayHeld(roomId: String) {
        val updates = synchronized(missedUpdates) { missedUpdates.filter { it.roomId == roomId } }
        val reactions = synchronized(missedReactions) { missedReactions.filter { it.roomId == roomId } }
        if (updates.isEmpty() && reactions.isEmpty()) return
        val stored = dao.storedMessageIds(roomId, (updates.map { it.messageId } + reactions.map { it.messageId }).distinct()).toSet()
        for (update in updates) {
            if (update.messageId !in stored) continue
            // Older revisions change nothing but are still dropped.
            if (dao.applyMessageUpdate(update)) mutableChanges.tryEmit(roomId)
            synchronized(missedUpdates) { missedUpdates.remove(update) }
        }
        for (event in reactions) {
            if (event.messageId !in stored) continue
            // Older events change nothing but are still dropped.
            dao.applyReactionEvent(event, me)
            synchronized(missedReactions) { missedReactions.remove(event) }
        }
    }

    /**
     * Stores a room that the user has just created or opened at the top of
     * the list, keeping what is stored of it. It waits for a listing under
     * way, so that the listing cannot delete it as unlisted.
     */
    internal suspend fun storeJoined(room: RoomEntity) {
        listLock.withLock {
            // A room as created or opened has no last_message_at; the listing's stays.
            val stored = dao.room(room.roomId)
            dao.addRoom(room.copy(lastMessageAt = room.lastMessageAt ?: stored?.lastMessageAt))
        }
        room.peerId?.let { loadProfiles(listOf(it)) }
    }

    /**
     * Deletes a room the user is no longer a member of, with its messages
     * and queue. A room read from the server for an earlier event is not
     * stored afterwards.
     */
    internal suspend fun forget(roomId: String) {
        departures.merge(roomId, 1L, Long::plus)
        listLock.withLock { dao.deleteRooms(listOf(roomId)) }
    }

    /** How often the roster of [roomId] has changed; see [rosterChanged]. */
    internal fun rosterVersion(roomId: String): Long = rosterChanges[roomId] ?: 0

    /** Records a change of a roster before it is written, so that a read under way starts again. */
    internal fun rosterChanged(roomId: String) {
        rosterChanges.merge(roomId, 1L, Long::plus)
    }

    /**
     * Reads the profiles of the users that [visible] shows on screen, once
     * it has stood still for [VISIBLE_SETTLE_MS]. A change cancels the
     * requests still waiting for the budget, and so does cancelling the
     * caller, so rows scrolled past and closed screens cost nothing. Runs
     * until cancelled. It runs in a screen, so nothing but cancellation
     * escapes it: a name that could not be read is read when the rows on
     * screen change or the screen opens again.
     */
    @OptIn(FlowPreview::class)
    suspend fun followVisibleProfiles(visible: Flow<List<String>>) {
        visible.distinctUntilChanged().debounce(VISIBLE_SETTLE_MS).collectLatest { userIds ->
            val unknown = try {
                unknownProfiles(userIds)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A database failure; the next change tries again.
                return@collectLatest
            }
            coroutineScope {
                unknown.forEach { launchProfile(it) }
            }
        }
    }

    private suspend fun applyCreated(roomId: String, message: MessageEntity) {
        // A room loaded because of this message shows it as unread.
        val readThrough = message.sequence - 1
        val result = dao.applyFollowing(roomId, listOf(message), live = true)
        replayHeld(roomId)
        when (result) {
            ChatDao.Following.APPLIED -> loadProfiles(listOf(message.senderId))
            ChatDao.Following.GAP, ChatDao.Following.NOT_LOADED -> scheduleRefresh(roomId, readThrough)
            ChatDao.Following.UNKNOWN_ROOM -> addRoom(roomId, readThrough)
        }
    }

    /**
     * Lists a room the user has just joined, then loads its messages, in the
     * background. [readThrough] is the position up to which its messages
     * count as read; without one, a new dialog is unread and a channel's
     * history is not, as for a room a sync finds (ChatDao.storeRoomList).
     * Events for the room while it is being added lower it
     * and make the attempt run once more after this one, so that a user who
     * left and joined again meanwhile still gets the room.
     */
    private fun addRoom(roomId: String, readThrough: Long?) {
        val add = synchronized(adding) {
            adding[roomId]?.let { queued ->
                queued.readThrough = listOfNotNull(queued.readThrough, readThrough).minOrNull()
                queued.again = true
                return
            }
            PendingAdd(readThrough).also { adding[roomId] = it }
        }
        scope.launch {
            try {
                while (true) {
                    tryAddRoom(roomId, add)
                    // Deciding to stop and leaving the map happen together, so
                    // that no event falls between them.
                    synchronized(adding) {
                        if (!add.again) {
                            adding.remove(roomId)
                            return@launch
                        }
                        add.again = false
                    }
                }
            } catch (e: Throwable) {
                synchronized(adding) { adding.remove(roomId) }
                throw e
            }
        }
    }

    private suspend fun tryAddRoom(roomId: String, add: PendingAdd) {
        val departed = departures[roomId] ?: 0
        val room = if (dao.room(roomId) != null) {
            null
        } else {
            try {
                request(Priority.BACKGROUND) { room(it, roomId) }
            } catch (e: ApiException) {
                // 404: not a member any more. Otherwise the next sync lists it.
                return
            }
        }
        if (room != null) {
            val stored = listLock.withLock {
                // The user left while the room was read.
                if ((departures[roomId] ?: 0) != departed) return@withLock false
                if (dao.room(roomId) == null) dao.addRoom(room.toEntity(me, activity = 0))
                true
            }
            if (!stored) return
            room.participantIds?.filter { it != me }?.let { loadProfiles(it) }
        }
        val asked = synchronized(adding) { add.readThrough }
        val dialog = room?.kind == RoomEntity.DIRECT
        scheduleRefresh(roomId, listOfNotNull(asked, if (dialog) 0L else null).minOrNull())
    }

    /**
     * Refreshes a room after live events, in the background. Events that
     * arrive while a refresh is waiting or under way add one more refresh
     * after it, not one each. [readThrough] is what counts as read if the
     * room is loaded now for the first time; the lowest one asked for wins.
     */
    private fun scheduleRefresh(roomId: String, readThrough: Long?) {
        val refresh = synchronized(pending) {
            pending[roomId]?.let { queued ->
                queued.again = true
                queued.readThrough = listOfNotNull(queued.readThrough, readThrough).minOrNull()
                return
            }
            PendingRefresh(readThrough).also { pending[roomId] = it }
        }
        scope.launch {
            try {
                while (true) {
                    refreshRoom(roomId, Priority.BACKGROUND, synchronized(pending) { refresh.readThrough })
                    synchronized(pending) {
                        if (!refresh.again) {
                            pending.remove(roomId)
                            return@launch
                        }
                        refresh.again = false
                    }
                }
            } catch (e: Exception) {
                synchronized(pending) { pending.remove(roomId) }
                // The next sync retries.
                if (e is CancellationException) throw e
            }
        }
    }

    /** Loads or catches up a room in the background, one refresh per room at a time. */
    private suspend fun refreshRoom(roomId: String, priority: Priority, readThrough: Long?) {
        roomLocks.getOrPut(roomId) { Mutex() }.withLock { loadOrCatchUp(roomId, priority, readThrough) }
    }

    private suspend fun loadOrCatchUp(roomId: String, priority: Priority, readThrough: Long?) {
        if (dao.timeline(roomId) == null) loadLatest(roomId, priority, readThrough) else catchUp(roomId, priority)
    }

    private suspend fun loadLatest(roomId: String, priority: Priority, readThrough: Long?) {
        val page = forRoom(roomId) {
            request(priority) { messages(it, roomId, cursor = null, after = null, limit = limits.history) }
        } ?: return
        dao.applyLatest(roomId, historyPage(roomId, null, limits.history, page), readThrough)
        replayHeld(roomId)
        loadSenders(roomId)
    }

    /**
     * Reads every message after the stored block. A room that is too far
     * behind, or whose catch-up does not match the API, is reset to its
     * latest page instead.
     */
    private suspend fun catchUp(roomId: String, priority: Priority) {
        repeat(limits.catchUpPages) {
            val block = dao.timeline(roomId) ?: return loadLatest(roomId, priority, readThrough = null)
            val page = forRoom(roomId) {
                request(priority) { messages(it, roomId, cursor = null, after = block.newest.toString(), limit = limits.catchUp) }
            } ?: return
            val (messages, more) = try {
                catchUpPage(roomId, block.newest, limits.catchUp, page)
            } catch (e: ApiException) {
                return loadLatest(roomId, priority, readThrough = null)
            }
            val result = dao.applyFollowing(roomId, messages, live = false)
            replayHeld(roomId)
            when (result) {
                ChatDao.Following.UNKNOWN_ROOM -> return
                ChatDao.Following.NOT_LOADED -> return loadLatest(roomId, priority, readThrough = null)
                ChatDao.Following.GAP -> Unit
                ChatDao.Following.APPLIED -> if (!more) return loadSenders(roomId)
            }
        }
        loadLatest(roomId, priority, readThrough = null)
    }

    /**
     * Runs a request for one room. A 404 means the user is no longer a
     * member: the room is deleted and null returned.
     */
    internal suspend fun <T> forRoom(roomId: String, request: suspend () -> T): T? = try {
        request()
    } catch (e: ApiException) {
        if (e.status != 404) throw e
        listLock.withLock { dao.deleteRooms(listOf(roomId)) }
        null
    }

    private suspend fun loadSenders(roomId: String) {
        loadProfiles(dao.unknownSenders(roomId))
    }

    /**
     * Reads the profiles that are not stored yet, in the background. An
     * account that no longer exists is stored without a name; other failures
     * are retried the next time the profile is needed.
     */
    private suspend fun loadProfiles(userIds: List<String>) {
        unknownProfiles(userIds).forEach { scope.launchProfile(it) }
    }

    /**
     * Reads a profile unless it is being read already. The job starts even
     * if it is cancelled first, so that its mark is always released; a
     * cancelled one sends nothing.
     */
    private fun CoroutineScope.launchProfile(userId: String) {
        if (!profilesInFlight.add(userId)) return
        profilesReading.update { it + 1 }
        launch(start = CoroutineStart.ATOMIC) {
            try {
                if (isActive) loadProfile(userId)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A database failure; the name is read the next time it is needed.
            } finally {
                profilesInFlight.remove(userId)
                profilesReading.update { it - 1 }
            }
        }
    }

    /** Until the profiles being read now are stored or have failed. */
    suspend fun awaitProfiles() {
        profilesReading.first { it == 0 }
    }

    /** The public profiles already stored for [userIds], including deleted accounts with a null name. */
    suspend fun storedProfiles(userIds: List<String>): Map<String, String?> {
        val wanted = userIds.filter(::isUuid).distinct()
        if (wanted.isEmpty()) return emptyMap()
        return wanted.chunked(500).flatMap { dao.profiles(it) }.associate { it.userId to it.username }
    }

    /**
     * Reads missing profiles for [userIds] at profile priority and returns
     * the stored names, including deleted accounts. A failure leaves a name
     * unknown for a later attempt instead of failing the caller.
     */
    suspend fun resolveProfiles(userIds: List<String>): Map<String, String?> {
        val wanted = userIds.filter { it != me && isUuid(it) }.distinct()
        if (wanted.isEmpty()) return emptyMap()
        val missing = unknownProfiles(wanted)
        if (missing.isNotEmpty()) {
            loadProfiles(missing)
            awaitProfiles()
        }
        return storedProfiles(wanted)
    }

    private suspend fun unknownProfiles(userIds: List<String>): List<String> {
        val wanted = userIds.distinct().filter { it != me && isUuid(it) }
        if (wanted.isEmpty()) return emptyList()
        val known = wanted.chunked(500).flatMap { dao.knownProfiles(it) }.toSet()
        return wanted.filter { it !in known }
    }

    private suspend fun loadProfile(userId: String) {
        val profile = try {
            request(Priority.PROFILE) { user(it, userId) }.let { ProfileEntity(userId, it.username) }
        } catch (e: ApiException) {
            if (e.status != 404) return
            ProfileEntity(userId, null)
        }
        dao.upsertProfiles(listOf(profile))
    }

    /** Sends a request within the budget; a 429 pauses every request. */
    internal suspend fun <T : Any> request(
        priority: Priority,
        call: suspend GatewayApi.(authorization: String) -> Response<T>,
    ): T {
        when (priority) {
            Priority.USER -> rate.takeNow()
            Priority.BACKGROUND -> rate.take()
            Priority.PROFILE -> rate.take(reserve = limits.profileReserve)
        }
        return connections.withPermit {
            val wait = gate.remaining()
            if (wait > 0) delay(wait)
            try {
                requests.send(call)
            } catch (e: CancellationException) {
                throw e
            } catch (e: ApiException) {
                if (e.status == 429) gate.pause(e.retryAfterSeconds)
                throw e
            }
        }
    }

    companion object {
        const val CONCURRENT_REQUESTS = 2

        /** Rooms a sync loads or catches up at the same time. */
        const val CONCURRENT_ROOMS = 2
        const val EVENT_BUFFER = 1024

        /** Reaction events held for messages not stored yet. */
        const val MISSED_REACTIONS = 256

        /** Update events held for messages not stored yet; each holds up to a whole message. */
        const val MISSED_UPDATES = 128

        /** Rooms with changed messages that [changes] keeps for a slow collector. */
        private const val CHANGES_BUFFER = 64

        /** Results per message search page (docs/chat/messages.md). */
        const val SEARCH_PAGE_LIMIT = 20

        /** How long the rows on screen must stay the same before their names are read. */
        const val VISIBLE_SETTLE_MS = 300L
    }
}
