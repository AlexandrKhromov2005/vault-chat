package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.net.CallCommand
import io.github.alexandrkhromov2005.vaultchat.core.net.CallDto
import io.github.alexandrkhromov2005.vaultchat.core.net.CallPage
import io.github.alexandrkhromov2005.vaultchat.core.net.CallSignalPage
import io.github.alexandrkhromov2005.vaultchat.core.net.CallSignalRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.CallSignalResult
import io.github.alexandrkhromov2005.vaultchat.core.net.CreateCallRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.CreateChannelRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustDto
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustPublishRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceChallenge
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceChallengeRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceDto
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceEnrollmentCompletionRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.EditMessageRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.EmptyCallBody
import io.github.alexandrkhromov2005.vaultchat.core.net.TurnResponse
import io.github.alexandrkhromov2005.vaultchat.core.net.EmailAcknowledgement
import io.github.alexandrkhromov2005.vaultchat.core.net.EmailVerificationRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.FileDto
import io.github.alexandrkhromov2005.vaultchat.core.net.KeyPackagePublishRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.KeyPackagePublicationDto
import io.github.alexandrkhromov2005.vaultchat.core.net.KeyPackageTakeDto
import io.github.alexandrkhromov2005.vaultchat.core.net.TakeKeyPackageRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.GatewayApi
import io.github.alexandrkhromov2005.vaultchat.core.net.LoginRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.MemberDto
import io.github.alexandrkhromov2005.vaultchat.core.net.MemberPage
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageDto
import io.github.alexandrkhromov2005.vaultchat.core.net.MessagePage
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageReactionsDto
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageSearchRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.NotRepeatable
import io.github.alexandrkhromov2005.vaultchat.core.net.OpenDirectRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.PresenceDto
import io.github.alexandrkhromov2005.vaultchat.core.net.PresencePage
import io.github.alexandrkhromov2005.vaultchat.core.net.PublicProfile
import io.github.alexandrkhromov2005.vaultchat.core.net.PushTokenRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.ReactionCountDto
import io.github.alexandrkhromov2005.vaultchat.core.net.RefreshTokenRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.RegisterRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.Registration
import io.github.alexandrkhromov2005.vaultchat.core.net.RequestProgress
import io.github.alexandrkhromov2005.vaultchat.core.net.RoomDto
import io.github.alexandrkhromov2005.vaultchat.core.net.RoomPage
import io.github.alexandrkhromov2005.vaultchat.core.net.SendMessageRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.ThreadPage
import io.github.alexandrkhromov2005.vaultchat.core.net.TokenPair
import io.github.alexandrkhromov2005.vaultchat.core.net.User
import io.github.alexandrkhromov2005.vaultchat.core.net.UserPage
import io.github.alexandrkhromov2005.vaultchat.core.net.call
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.ResponseBody
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.ByteString.Companion.encodeUtf8
import okio.buffer
import retrofit2.Response
import java.time.Instant
import java.util.Collections
import java.util.Locale
import java.util.TreeMap

/**
 * A model of the Gateway's chat API for one user, with the paging rules of
 * docs/api/gateway.yaml: rooms most recently active first, history newest
 * first before a cursor, catch-up oldest first after a position.
 */
class FakeChatServer(val me: String) : GatewayApi {
    /** Rooms of [me], most recently active first. */
    val rooms: MutableList<RoomDto> = Collections.synchronizedList(mutableListOf())
    val messages = mutableMapOf<String, MutableList<MessageDto>>()
    val profiles = mutableMapOf<String, String>()

    /** Members of each room by user ID, with the time they joined. */
    val members = mutableMapOf<String, TreeMap<String, String>>()
    private val log: MutableList<String> = Collections.synchronizedList(mutableListOf())

    /** The calls so far, in order. */
    fun calls(): List<String> = synchronized(log) { log.toList() }

    /** Answers a call with this HTTP error status instead, when it returns one. */
    @Volatile
    var intercept: (String) -> Int? = { null }

    /**
     * Runs after a send has been stored (or found as a repeat), before the
     * answer; throwing an IOException here loses the answer.
     */
    @Volatile
    var afterSend: suspend (MessageDto) -> Unit = {}

    /** What a send answers instead of the stored message. */
    @Volatile
    var reply: (MessageDto) -> MessageDto = { it }

    /** What a search answers instead. */
    @Volatile
    var searchReply: (UserPage) -> UserPage = { it }

    /** Runs before a message search is answered; suspending here holds the answer back. */
    @Volatile
    var beforeMessageSearch: suspend (roomId: String, request: MessageSearchRequest) -> Unit = { _, _ -> }

    /** What a message search page answers instead. */
    @Volatile
    var messageSearchReply: (MessagePage) -> MessagePage = { it }

    /** What opening a dialog or creating a channel answers instead of the room. */
    @Volatile
    var roomReply: (RoomDto) -> RoomDto = { it }

    /** Runs after a channel has been created, before the answer; throwing an IOException here loses it. */
    @Volatile
    var afterCreate: suspend (RoomDto) -> Unit = {}

    /** What a member page answers instead. */
    @Volatile
    var memberReply: (MemberPage) -> MemberPage = { it }

    /** What a presence page answers instead. */
    @Volatile
    var presenceReply: (PresencePage) -> PresencePage = { it }

    /** Presence states by room and user; absent means offline without a last-seen time. */
    private val presenceStates = mutableMapOf<String, MutableMap<String, PresenceDto>>()

    /** Sets what [presence] reports for [userId] in [roomId]. */
    @Synchronized
    fun setPresence(roomId: String, userId: String, status: String = "online", lastSeen: String? = null) {
        presenceStates.getOrPut(roomId) { mutableMapOf() }[userId] = PresenceDto(userId, status, lastSeen)
    }

    /** Runs after a member page has been prepared, before it is returned. */
    @Volatile
    var afterMemberPage: (index: Int) -> Unit = {}

    /** Runs before a profile is read; suspending here holds the answer back. */
    @Volatile
    var beforeUser: suspend () -> Unit = {}

    /** Runs after a room page has been prepared, before it is returned. */
    @Volatile
    var afterRoomPage: (index: Int) -> Unit = {}

    private var clock = Instant.parse("2026-10-27T12:00:00Z")
    private var roomPages = 0
    private var memberPages = 0
    private var created = 0

    private fun tick(): String {
        clock = clock.plusSeconds(1)
        return clock.toString()
    }

    fun id(kind: Int, n: Int) = "00000000-0000-4000-8%03d-%012d".format(kind, n)

    @Synchronized
    fun addChannel(n: Int, name: String = "room $n"): String {
        val roomId = id(1, n)
        rooms.add(0, RoomDto(roomId, "channel", name = name, ownerId = me, createdAt = tick()))
        messages[roomId] = mutableListOf()
        members[roomId] = TreeMap(mapOf(me to tick()))
        return roomId
    }

    /** A channel of someone else that [me] is a member of. */
    @Synchronized
    fun addForeignChannel(n: Int, owner: String): String {
        val roomId = id(1, n)
        rooms.add(0, RoomDto(roomId, "channel", name = "room $n", ownerId = owner, createdAt = tick()))
        messages[roomId] = mutableListOf()
        members[roomId] = TreeMap(mapOf(me to tick(), owner to tick()))
        return roomId
    }

    @Synchronized
    fun join(roomId: String, userId: String) {
        members.getValue(roomId)[userId] = tick()
    }

    @Synchronized
    fun addDialog(n: Int, peer: String, peerName: String): String {
        val roomId = id(1, n)
        profiles[peer] = peerName
        rooms.add(0, RoomDto(roomId, "direct", createdAt = tick(), participantIds = listOf(me, peer).sorted()))
        messages[roomId] = mutableListOf()
        members[roomId] = TreeMap(mapOf(me to tick(), peer to tick()))
        return roomId
    }

    @Synchronized
    fun removeRoom(roomId: String) {
        rooms.removeAll { it.roomId == roomId }
    }

    /** Stores a message and moves its room to the top. */
    @Synchronized
    fun post(roomId: String, sender: String = me, text: String = "text"): MessageDto {
        val n = messages.getValue(roomId).size + 1
        return store(roomId, sender, id(3, n + roomId.hashCode().and(0xffff) * 1000), "$text $n")
    }

    /** Stores a message with exactly this key and text, and moves its room to the top. */
    @Synchronized
    fun store(roomId: String, sender: String, clientMessageId: String, text: String, attachmentIds: List<String> = emptyList()): MessageDto {
        val list = messages.getValue(roomId)
        val message = MessageDto(
            messageId = id(2, list.size + 1 + roomId.hashCode().and(0xffff) * 1000),
            roomId = roomId,
            senderId = sender,
            clientMessageId = clientMessageId,
            text = text,
            attachmentIds = attachmentIds.ifEmpty { null },
            sequence = list.size + 1L,
            createdAt = tick(),
        )
        list += message
        val index = rooms.indexOfFirst { it.roomId == roomId }
        if (index >= 0) rooms.add(0, rooms.removeAt(index).copy(lastMessageAt = message.createdAt))
        return message
    }

    fun postMany(roomId: String, count: Int, sender: String = me) = repeat(count) { post(roomId, sender) }

    private fun <T> ok(body: T): Response<T> = Response.success(body)

    private fun <T> error(code: Int, errorCode: String = "error"): Response<T> =
        Response.error(
            """{"error":{"code":"$errorCode","message":"HTTP $code"}}""".toResponseBody("application/json".toMediaType()),
            okhttp3.Response.Builder()
                .request(Request.Builder().url("http://127.0.0.1/").build())
                .protocol(Protocol.HTTP_1_1)
                .code(code)
                .message("")
                .header("Retry-After", "1")
                .build(),
        )

    override suspend fun rooms(authorization: String, cursor: String?, limit: Int): Response<RoomPage> {
        log += "rooms $cursor"
        intercept("rooms")?.let { return error(it) }
        val page = synchronized(this) {
            val start = cursor?.toInt() ?: 0
            val snapshot = rooms.toList()
            val end = minOf(snapshot.size, start + limit)
            RoomPage(snapshot.subList(start, end), if (end < snapshot.size) end.toString() else "")
        }
        afterRoomPage(roomPages++)
        return ok(page)
    }

    override suspend fun room(authorization: String, roomId: String): Response<RoomDto> {
        log += "room $roomId"
        intercept("room $roomId")?.let { return error(it) }
        return synchronized(this) { rooms.firstOrNull { it.roomId == roomId } }?.let(::ok) ?: error(404)
    }

    override suspend fun messages(authorization: String, roomId: String, cursor: String?, after: String?, limit: Int): Response<MessagePage> {
        log += "messages $roomId cursor=$cursor after=$after"
        intercept("messages $roomId")?.let { return error(it) }
        val answer = synchronized(this) {
            if (rooms.none { it.roomId == roomId }) return error(404)
            val list = messages.getValue(roomId)
            if (after != null) {
                val page = list.filter { it.sequence > after.toLong() }.take(limit)
                val more = page.isNotEmpty() && page.last().sequence < list.size
                ok(MessagePage(page.map(::withReactions), if (more) page.last().sequence.toString() else ""))
            } else {
                val before = cursor?.toLong() ?: Long.MAX_VALUE
                val page = list.filter { it.sequence < before }.reversed().take(limit)
                val more = page.isNotEmpty() && page.last().sequence > 1
                ok(MessagePage(page.map(::withReactions), if (more) page.last().sequence.toString() else ""))
            }
        }
        afterMessagePage(roomId)
        return answer
    }

    /** Stores by (room, sender, key) like Chat: a repeat returns the original, another text is a conflict. */
    override suspend fun sendMessage(authorization: String, roomId: String, body: SendMessageRequest): Response<MessageDto> {
        log += "send $roomId ${body.clientMessageId}"
        intercept("send $roomId")?.let { return error(it) }
        val message = synchronized(this) {
            if (rooms.none { it.roomId == roomId }) return error(404)
            // Like Chat, every file is checked with Media first, a repeat too.
            val ids = body.attachmentIds.orEmpty()
            val foreign = ids.any { id -> files[id]?.first?.let { it.roomId != roomId || it.ownerId != me } ?: true }
            if (ids.size > 5 || ids.toSet().size != ids.size || foreign) return error(400)
            val existing = messages.getValue(roomId).firstOrNull { it.senderId == me && it.clientMessageId == body.clientMessageId }
            when {
                existing == null -> store(roomId, me, body.clientMessageId, body.text, ids)
                // An edited or deleted message is answered as it is now, without comparing (ADR 0016).
                existing.revision > 0 -> existing
                existing.text != body.text || existing.attachmentIds.orEmpty() != ids -> return error(409)
                else -> existing
            }
        }
        afterSend(message)
        return ok(reply(message))
    }

    /**
     * Searches immutable message text in a plain room, newest first
     * (docs/chat/messages.md). Absent rooms and nonmembers answer 404; rooms
     * whose mode is not plain answer 409.
     */
    override suspend fun searchMessages(
        authorization: String,
        roomId: String,
        body: MessageSearchRequest,
    ): Response<MessagePage> {
        log += "messages search $roomId query=${body.query} mode=${body.mode} cursor=${body.cursor} limit=${body.limit}"
        intercept("messages search $roomId")?.let { return error(it) }
        if (!validSearchQuery(body.query)) return error(400)
        if (body.mode != "prefix" && body.mode != "phrase") return error(400)
        if (body.cursor.isNotEmpty() && !SEARCH_CURSOR.matches(body.cursor)) return error(400)
        val before = if (body.cursor.isEmpty()) Long.MAX_VALUE else body.cursor.toLongOrNull() ?: return error(400)
        if (body.limit < 0 || body.limit > 50) return error(400)
        val limit = if (body.limit == 0) 20 else body.limit
        beforeMessageSearch(roomId, body)
        val page = synchronized(this) {
            val room = rooms.firstOrNull { it.roomId == roomId } ?: return error(404)
            if (members[roomId]?.containsKey(me) != true) return error(404)
            if (room.encryptionMode != "plain") return error(409)
            val matching = messages[roomId].orEmpty()
                .asSequence()
                .filter { it.sequence < before && it.deletedAt == null }
                .filter { matchesSearch(it.text, body.query, body.mode) }
                .sortedByDescending { it.sequence }
                .toList()
            val slice = matching.take(limit + 1)
            val result = slice.take(limit)
            MessagePage(result.map(::withReactions), if (slice.size > limit) result.last().sequence.toString() else "")
        }
        return ok(messageSearchReply(page))
    }

    // Reactions (docs/chat/messages.md): for each message, the users of each
    // key and the version, which grows with every change.
    private val reactionUsers = mutableMapOf<String, MutableMap<String, MutableSet<String>>>()
    private val reactionVersions = mutableMapOf<String, Long>()

    /** Runs after a history or catch-up page has been read, before it is returned; suspending here holds it back. */
    @Volatile
    var afterMessagePage: suspend (roomId: String) -> Unit = {}

    /** Runs before a reaction is answered; suspending here holds the answer back. */
    @Volatile
    var beforeReactionAnswer: suspend () -> Unit = {}

    /** The aggregate of [messageId] as [viewer] reads it, in the order of the set. */
    @Synchronized
    fun aggregate(messageId: String, viewer: String = me): List<ReactionCountDto> {
        val users = reactionUsers[messageId].orEmpty()
        return REACTION_KEYS.mapNotNull { key ->
            users[key]?.takeIf { it.isNotEmpty() }?.let { ReactionCountDto(key, it.size.toLong(), me = viewer in it) }
        }
    }

    @Synchronized
    fun reactionsVersion(messageId: String): Long = reactionVersions[messageId] ?: 0

    @Synchronized
    private fun withReactions(message: MessageDto): MessageDto {
        val version = reactionVersions[message.messageId] ?: return message
        return message.copy(reactions = aggregate(message.messageId).ifEmpty { null }, reactionsVersion = version)
    }

    /**
     * Puts or removes [user]'s reaction like Chat and returns the event every
     * member receives, or null when nothing changed.
     */
    @Synchronized
    fun react(roomId: String, messageId: String, user: String, key: String, reacted: Boolean): Frame.ReactionUpdated? {
        val users = reactionUsers.getOrPut(messageId) { mutableMapOf() }.getOrPut(key) { mutableSetOf() }
        val changed = if (reacted) users.add(user) else users.remove(user)
        if (!changed) return null
        val version = (reactionVersions[messageId] ?: 0) + 1
        reactionVersions[messageId] = version
        val shared = aggregate(messageId).map { it.copy(me = false) }
        return Frame.ReactionUpdated(roomId, messageId, user, key, reacted, version, shared)
    }

    override suspend fun putReaction(authorization: String, roomId: String, messageId: String, reaction: String) =
        setReaction(roomId, messageId, reaction, reacted = true)

    override suspend fun deleteReaction(authorization: String, roomId: String, messageId: String, reaction: String) =
        setReaction(roomId, messageId, reaction, reacted = false)

    private suspend fun setReaction(roomId: String, messageId: String, key: String, reacted: Boolean): Response<MessageReactionsDto> {
        log += "react ${if (reacted) "PUT" else "DELETE"} $roomId $messageId $key"
        intercept("react $roomId")?.let { return error(it) }
        val answer = synchronized(this) {
            if (rooms.none { it.roomId == roomId } || messages[roomId].orEmpty().none { it.messageId == messageId }) return error(404)
            if (key !in REACTION_KEYS) return error(400)
            react(roomId, messageId, me, key, reacted)
            MessageReactionsDto(messageId, aggregate(messageId), reactionsVersion(messageId))
        }
        beforeReactionAnswer()
        return ok(answer)
    }

    // Edits and deletion (ADR 0016): the stored message is replaced in place,
    // so history, catch-up and repeats of a send answer its current state.

    /** Runs before an edit or a deletion is answered; suspending here holds the answer back. */
    @Volatile
    var beforeChangeAnswer: suspend () -> Unit = {}

    /** Moves the server's clock, such as past the edit window. */
    @Synchronized
    fun advance(seconds: Long) {
        clock = clock.plusSeconds(seconds)
    }

    /**
     * Edits ([text]) or deletes (null) a message as another device or member
     * would, without the checks of the API, and returns the event every member
     * receives.
     */
    @Synchronized
    fun change(roomId: String, messageId: String, text: String?): Frame.MessageUpdated {
        val list = messages.getValue(roomId)
        val index = list.indexOfFirst { it.messageId == messageId }
        list[index] = if (text != null) edited(list[index], text) else tombstone(list[index])
        return Frame.MessageUpdated(roomId, list[index])
    }

    private fun edited(message: MessageDto, text: String) =
        message.copy(text = text, revision = message.revision + 1, editedAt = tick())

    // Reactions go with the text; the version grows when some were erased.
    private fun tombstone(message: MessageDto): MessageDto {
        if (reactionUsers.remove(message.messageId)?.values?.any { it.isNotEmpty() } == true) {
            reactionVersions[message.messageId] = (reactionVersions[message.messageId] ?: 0) + 1
        }
        return message.copy(text = "", attachmentIds = null, revision = message.revision + 1, deletedAt = tick())
    }

    // The checks every change makes first, in Chat's order; the message's index, or the refusal.
    private fun changeable(roomId: String, messageId: String): Pair<Int?, Response<MessageDto>?> {
        val room = rooms.firstOrNull { it.roomId == roomId } ?: return null to error(404, "not_found")
        if (members[roomId]?.containsKey(me) != true) return null to error(404, "not_found")
        val index = messages.getValue(roomId).indexOfFirst { it.messageId == messageId }
        if (index < 0) return null to error(404, "not_found")
        if (room.encryptionMode != "plain") return null to error(409, "failed_precondition")
        return index to null
    }

    override suspend fun editMessage(authorization: String, roomId: String, messageId: String, body: EditMessageRequest): Response<MessageDto> {
        log += "edit $roomId $messageId ${body.revision}"
        intercept("edit $roomId")?.let { return error(it) }
        val answer = synchronized(this) {
            val (index, refused) = changeable(roomId, messageId)
            if (refused != null) return refused
            val list = messages.getValue(roomId)
            val message = list[index!!]
            when {
                message.senderId != me -> return error(403, "permission_denied")
                message.deletedAt != null -> return error(409, "failed_precondition")
                message.text == body.text -> message
                message.revision != body.revision -> return error(409, "conflict")
                clock.isAfter(Instant.parse(message.createdAt).plusSeconds(EDIT_WINDOW_SECONDS)) ->
                    return error(409, "failed_precondition")
                body.text.isEmpty() && message.attachmentIds.isNullOrEmpty() -> return error(400, "invalid_argument")
                else -> edited(message, body.text).also { list[index] = it }
            }.let(::withReactions)
        }
        beforeChangeAnswer()
        return ok(answer)
    }

    override suspend fun deleteMessage(authorization: String, roomId: String, messageId: String): Response<MessageDto> {
        log += "delete $roomId $messageId"
        intercept("delete $roomId")?.let { return error(it) }
        val answer = synchronized(this) {
            val (index, refused) = changeable(roomId, messageId)
            if (refused != null) return refused
            val room = rooms.first { it.roomId == roomId }
            val list = messages.getValue(roomId)
            val message = list[index!!]
            val owner = room.kind == "channel" && room.ownerId == me
            when {
                message.senderId != me && !owner -> return error(403, "permission_denied")
                message.deletedAt != null -> message
                else -> tombstone(message).also { list[index] = it }
            }.let(::withReactions)
        }
        beforeChangeAnswer()
        return ok(answer)
    }

    private fun validSearchQuery(query: String): Boolean {
        if (query.toByteArray(Charsets.UTF_8).size > 512) return false
        if (query.codePointCount(0, query.length) > 128) return false
        if (query.any { Character.isISOControl(it.code) && it != '\n' && it != '\t' }) return false
        val trimmed = query.trim()
        if (trimmed.isEmpty()) return false
        val terms = trimmed.split(SEARCH_SPACE)
        if (terms.size > 8) return false
        return terms.all { term -> term.any { it.isLetterOrDigit() } }
    }

    private fun matchesSearch(text: String, query: String, mode: String): Boolean {
        val messageTokens = searchTokens(text)
        if (messageTokens.isEmpty()) return false
        return when (mode) {
            "prefix" -> {
                val terms = query.trim().split(SEARCH_SPACE).flatMap { searchTokens(it) }
                terms.isNotEmpty() && terms.all { term -> messageTokens.any { it.startsWith(term) } }
            }
            "phrase" -> {
                val phrase = searchTokens(query)
                phrase.isNotEmpty() && messageTokens.windowed(phrase.size).any { it == phrase }
            }
            else -> false
        }
    }

    private fun searchTokens(value: String): List<String> =
        SEARCH_WORD.findAll(value.lowercase(Locale.ROOT)).map { it.value }.toList()

    /** The messages of [me] in a room, oldest first. */
    @Synchronized
    fun sent(roomId: String): List<MessageDto> = messages.getValue(roomId).filter { it.senderId == me }

    override suspend fun user(authorization: String, userId: String): Response<PublicProfile> {
        log += "user $userId"
        intercept("user $userId")?.let { return error(it) }
        beforeUser()
        return synchronized(this) { profiles[userId] }?.let { ok(PublicProfile(userId, it)) } ?: error(404)
    }

    override suspend fun searchUsers(authorization: String, query: String, limit: Int): Response<UserPage> {
        log += "search $query"
        intercept("search $query")?.let { return error(it) }
        val users = synchronized(this) {
            profiles.filter { (id, name) -> id != me && name.lowercase().startsWith(query.lowercase()) }
                .map { (id, name) -> PublicProfile(id, name) }
                .sortedBy { it.username.lowercase() }
                .take(limit)
        }
        return ok(searchReply(UserPage(users)))
    }

    override suspend fun openDirect(authorization: String, body: OpenDirectRequest): Response<RoomDto> {
        log += "direct ${body.peerUserId}"
        intercept("direct")?.let { return error(it) }
        val room = synchronized(this) {
            if (body.peerUserId !in profiles) return error(404)
            val pair = listOf(me, body.peerUserId).sorted()
            rooms.firstOrNull { it.kind == "direct" && it.participantIds == pair }
                ?: run {
                    val roomId = id(5, rooms.size + 1)
                    RoomDto(roomId, "direct", createdAt = tick(), participantIds = pair).also {
                        rooms.add(0, it)
                        messages[roomId] = mutableListOf()
                        members[roomId] = TreeMap(mapOf(me to tick(), body.peerUserId to tick()))
                    }
                }
        }
        return ok(roomReply(room))
    }

    /** Channels created so far, including those whose answer was lost. */
    @Synchronized
    fun created(): Int = created

    override suspend fun createChannel(authorization: String, body: CreateChannelRequest, once: NotRepeatable): Response<RoomDto> {
        log += "create ${body.name}"
        intercept("create")?.let { return error(it) }
        val room = synchronized(this) {
            created++
            val roomId = id(6, created)
            RoomDto(roomId, "channel", name = body.name, ownerId = me, private = body.private, createdAt = tick()).also {
                rooms.add(0, it)
                messages[roomId] = mutableListOf()
                members[roomId] = TreeMap(mapOf(me to tick()))
            }
        }
        afterCreate(room)
        return ok(roomReply(room))
    }

    override suspend fun members(authorization: String, roomId: String, cursor: String?, limit: Int): Response<MemberPage> {
        log += "members $roomId cursor=$cursor"
        intercept("members $roomId")?.let { return error(it) }
        val page = synchronized(this) {
            if (rooms.none { it.roomId == roomId }) return error(404)
            val all = members.getValue(roomId)
            val after = if (cursor == null) all else all.tailMap(cursor, false)
            val page = after.entries.take(limit).map { MemberDto(it.key, it.value) }
            val more = after.size > page.size
            MemberPage(page, if (more) page.last().userId else "")
        }
        afterMemberPage(memberPages++)
        return ok(memberReply(page))
    }

    override suspend fun presence(authorization: String, roomId: String, cursor: String?, limit: Int): Response<PresencePage> {
        log += "presence $roomId cursor=$cursor"
        intercept("presence $roomId")?.let { return error(it) }
        val page = synchronized(this) {
            if (rooms.none { it.roomId == roomId }) return error(404)
            val all = members.getValue(roomId)
            val after = if (cursor == null) all else all.tailMap(cursor, false)
            val entries = after.entries.take(limit).map { (userId, _) ->
                val state = presenceStates[roomId]?.get(userId)
                val status = state?.status ?: "offline"
                PresenceDto(userId, status, if (status == "online") null else state?.lastSeen)
            }
            val more = after.size > entries.size && entries.isNotEmpty()
            PresencePage(entries, if (more) entries.last().userId else "")
        }
        return ok(presenceReply(page))
    }

    // Retrofit gives a 204 a null body.
    private fun noContent(): Response<Unit> = Response.success<Unit>(204, null)

    override suspend fun addMember(authorization: String, roomId: String, userId: String): Response<Unit> {
        log += "add $roomId $userId"
        intercept("add $roomId")?.let { return error(it) }
        synchronized(this) {
            val room = rooms.firstOrNull { it.roomId == roomId } ?: return error(404)
            if (room.kind == "direct") return error(403)
            if (room.ownerId != me) return error(403)
            if (userId !in profiles) return error(404)
            members.getValue(roomId).putIfAbsent(userId, tick())
        }
        return noContent()
    }

    override suspend fun removeMember(authorization: String, roomId: String, userId: String): Response<Unit> {
        log += "remove $roomId $userId"
        intercept("remove $roomId")?.let { return error(it) }
        synchronized(this) {
            val room = rooms.firstOrNull { it.roomId == roomId } ?: return error(404)
            if (room.kind == "direct" || room.ownerId != me) return error(403)
            if (userId == room.ownerId) return error(409)
            members.getValue(roomId).remove(userId)
        }
        return noContent()
    }

    override suspend fun leave(authorization: String, roomId: String): Response<Unit> {
        log += "leave $roomId"
        intercept("leave $roomId")?.let { return error(it) }
        synchronized(this) {
            val room = rooms.firstOrNull { it.roomId == roomId } ?: return error(404)
            if (room.kind == "direct") return error(403)
            if (room.ownerId == me) return error(409)
            members.getValue(roomId).remove(me)
            rooms.remove(room)
        }
        return noContent()
    }

    /** Stored files with their content, by file ID. */
    val files = mutableMapOf<String, Pair<FileDto, ByteArray>>()

    /** Stores a file of a room as an upload of [owner] would. */
    @Synchronized
    fun addFile(roomId: String, n: Int, content: ByteArray, name: String = "file $n.txt", type: String = "text/plain; charset=utf-8", owner: String = me): FileDto {
        val file = FileDto(id(5, n), roomId, owner, name, type, content.size.toLong(), tick())
        files[file.fileId] = file to content
        return file
    }

    /** What reading a file's metadata answers instead. */
    @Volatile
    var fileReply: (FileDto) -> FileDto = { it }

    /** What a download sends instead of the stored content. */
    @Volatile
    var contentReply: (ByteArray) -> ByteArray = { it }

    // A file is readable for current members of its room only.
    @Synchronized
    private fun readable(fileId: String): Pair<FileDto, ByteArray>? {
        val stored = files[fileId] ?: return null
        return stored.takeIf { rooms.any { room -> room.roomId == stored.first.roomId } }
    }

    override suspend fun file(authorization: String, fileId: String): Response<FileDto> {
        log += "file $fileId"
        intercept("file $fileId")?.let { return error(it) }
        val (file, _) = readable(fileId) ?: return error(404)
        return Response.success(fileReply(file))
    }

    override suspend fun fileContent(authorization: String, fileId: String): Response<ResponseBody> {
        log += "content $fileId"
        intercept("content $fileId")?.let { return error(it) }
        val (file, content) = readable(fileId) ?: return error(404)
        return Response.success(contentReply(content).toResponseBody(file.contentType.toMediaType()))
    }

    /** What an upload answers instead of the stored file. */
    @Volatile
    var uploadReply: (FileDto) -> FileDto = { it }

    /**
     * Runs after an upload has been stored, before the answer; throwing an
     * IOException here loses the answer.
     */
    @Volatile
    var afterUpload: suspend (FileDto) -> Unit = {}

    /** The sink an upload's body is written to; a failing one breaks the connection while it is sent. */
    @Volatile
    var uploadSink: () -> okio.Sink = { okio.blackholeSink() }

    /** Runs before an upload's body is written; throwing an IOException here is a connection that cannot be opened. */
    @Volatile
    var beforeUpload: () -> Unit = {}

    /** Answers an upload with this status once its whole body has arrived, when it returns one. */
    @Volatile
    var uploadStatus: () -> Int? = { null }

    private var uploaded = 0

    /** Reads the multipart body as the Gateway does and stores the file unless the body broke off. */
    override suspend fun uploadFile(authorization: String, roomId: String, body: RequestBody): Response<FileDto> {
        log += "upload $roomId"
        intercept("upload $roomId")?.let { return error(it) }
        beforeUpload()
        val buffer = okio.Buffer()
        val sink = uploadSink()
        // Through a tee: what reaches the server, and what the test's sink lets through.
        val tee = object : okio.ForwardingSink(sink) {
            override fun write(source: okio.Buffer, byteCount: Long) {
                source.copyTo(buffer, 0, byteCount)
                super.write(source, byteCount)
            }
        }
        val out = tee.buffer()
        // Cancelling the call stops the writing, as OkHttp does by closing the socket.
        runInterruptible(Dispatchers.IO) {
            body.writeTo(out)
            out.flush()
        }
        val text = buffer.readByteString()
        val boundary = body.contentType()!!.parameter("boundary")!!
        val closing = "\r\n--$boundary--\r\n".encodeUtf8()
        if (!text.endsWith(closing)) return error(400)
        uploadStatus()?.let { return error(it) }
        val headEnd = text.indexOf("\r\n\r\n".encodeUtf8())
        val head = text.substring(0, headEnd).utf8()
        val name = Regex("filename=\"((?:[^\"\\\\]|\\\\.)*)\"").find(head)!!.groupValues[1].replace(Regex("\\\\(.)"), "$1")
        val content = text.substring(headEnd + 4, text.size - closing.size).toByteArray()
        val file = synchronized(this) {
            if (rooms.none { it.roomId == roomId }) return error(404)
            if (content.isEmpty()) return error(400)
            uploaded++
            val type = when {
                content.size >= 8 && content[0] == 0x89.toByte() && content[1] == 0x50.toByte() -> "image/png"
                content.size >= 3 && content[0] == 0xff.toByte() && content[1] == 0xd8.toByte() -> "image/jpeg"
                String(content, 0, minOf(5, content.size)) == "%PDF-" -> "application/pdf"
                else -> "text/plain; charset=utf-8"
            }
            addFile(roomId, 100 + uploaded, content, name, type)
        }
        afterUpload(file)
        return Response.success(201, uploadReply(file))
    }

    /** Files stored by uploads, in order. */
    fun uploads(): List<FileDto> = synchronized(this) { files.values.map { it.first }.filter { it.fileId > id(5, 100) }.sortedBy { it.fileId } }

    /** Requests as the client sends them, through the same error mapping. */
    val requests = object : ChatRequests {
        override suspend fun <T : Any> send(request: suspend GatewayApi.(authorization: String) -> Response<T>): T =
            call { this@FakeChatServer.request("Bearer test") }.body
    }

    override suspend fun listReplies(
        authorization: String,
        roomId: String,
        messageId: String,
        cursor: String?,
        after: String?,
        limit: Int,
    ): Response<ThreadPage> = throw UnsupportedOperationException()

    override suspend fun createCall(authorization: String, body: CreateCallRequest): Response<CallDto> = throw UnsupportedOperationException()
    override suspend fun activeCalls(authorization: String): Response<CallPage> = throw UnsupportedOperationException()
    override suspend fun call(authorization: String, callId: String): Response<CallDto> = throw UnsupportedOperationException()
    override suspend fun acceptCall(authorization: String, callId: String, body: CallCommand): Response<CallDto> = throw UnsupportedOperationException()
    override suspend fun rejectCall(authorization: String, callId: String, body: CallCommand): Response<CallDto> = throw UnsupportedOperationException()
    override suspend fun cancelCall(authorization: String, callId: String, body: CallCommand): Response<CallDto> = throw UnsupportedOperationException()
    override suspend fun connectedCall(authorization: String, callId: String, body: CallCommand): Response<CallDto> = throw UnsupportedOperationException()
    override suspend fun endCall(authorization: String, callId: String, body: CallCommand): Response<CallDto> = throw UnsupportedOperationException()
    override suspend fun heartbeatCall(authorization: String, callId: String, body: CallCommand): Response<CallDto> = throw UnsupportedOperationException()
    override suspend fun signalCall(authorization: String, callId: String, body: CallSignalRequest): Response<CallSignalResult> = throw UnsupportedOperationException()
    override suspend fun callSignals(authorization: String, callId: String, after: Long): Response<CallSignalPage> = throw UnsupportedOperationException()
    override suspend fun turnCall(authorization: String, callId: String, body: EmptyCallBody): Response<TurnResponse> = throw UnsupportedOperationException()

    override suspend fun register(body: RegisterRequest): Response<Registration> = throw UnsupportedOperationException()

    override suspend fun login(body: LoginRequest): Response<TokenPair> = throw UnsupportedOperationException()

    override suspend fun requestEmailVerification(body: EmailVerificationRequest): Response<EmailAcknowledgement> =
        throw UnsupportedOperationException()

    override suspend fun refresh(body: RefreshTokenRequest, progress: RequestProgress): Response<TokenPair> =
        throw UnsupportedOperationException()

    override suspend fun logout(body: RefreshTokenRequest): Response<Unit> = throw UnsupportedOperationException()

    override suspend fun me(authorization: String): Response<User> = throw UnsupportedOperationException()

    override suspend fun registerPushToken(authorization: String, body: PushTokenRequest): Response<Unit> =
        throw UnsupportedOperationException()

    override suspend fun deviceTrust(authorization: String, userId: String): Response<DeviceTrustDto> =
        throw UnsupportedOperationException()

    override suspend fun publishTrust(
        authorization: String,
        body: DeviceTrustPublishRequest,
        once: NotRepeatable,
    ): Response<DeviceTrustDto> = throw UnsupportedOperationException()

    override suspend fun publishKeyPackage(
        authorization: String,
        deviceId: String,
        ref: String,
        body: KeyPackagePublishRequest,
    ): Response<KeyPackagePublicationDto> = throw UnsupportedOperationException()

    override suspend fun takeKeyPackage(
        authorization: String,
        roomId: String,
        body: TakeKeyPackageRequest,
        once: NotRepeatable,
    ): Response<KeyPackageTakeDto> = throw UnsupportedOperationException()

    override suspend fun pairDeliveryAckChallenge(
        authorization: String,
        body: RequestBody,
        once: NotRepeatable,
    ): Response<ResponseBody> = throw UnsupportedOperationException("private pair ACK fixture unavailable")

    override suspend fun pairDeliveryAck(
        authorization: String,
        body: RequestBody,
        once: NotRepeatable,
    ): Response<ResponseBody> = throw UnsupportedOperationException("private pair ACK fixture unavailable")

    override suspend fun pairDeliveryOwnerManifestStatusChallenge(
        authorization: String,
        body: RequestBody,
        once: NotRepeatable,
    ): Response<ResponseBody> = throw UnsupportedOperationException("private owner status fixture unavailable")

    override suspend fun pairDeliveryOwnerManifestStatus(
        authorization: String,
        body: RequestBody,
        once: NotRepeatable,
    ): Response<ResponseBody> = throw UnsupportedOperationException("private owner status fixture unavailable")

    override suspend fun beginDeviceEnrollment(
        authorization: String,
        body: DeviceChallengeRequest,
        once: NotRepeatable,
    ): Response<DeviceChallenge> = throw UnsupportedOperationException()

    override suspend fun completeDeviceEnrollment(
        authorization: String,
        body: DeviceEnrollmentCompletionRequest,
        once: NotRepeatable,
    ): Response<DeviceDto> = throw UnsupportedOperationException()

    override suspend fun device(authorization: String, deviceId: String): Response<DeviceDto> =
        throw UnsupportedOperationException()

    override suspend fun revokeDevice(authorization: String, deviceId: String): Response<Unit> =
        throw UnsupportedOperationException()

    private companion object {
        /** The set of ADR 0015, kept apart from the client's own list. */
        val REACTION_KEYS = listOf("thumbs_up", "thumbs_down", "heart", "laugh", "surprised", "sad", "fire", "party")
        const val EDIT_WINDOW_SECONDS = 48L * 60 * 60
        val SEARCH_CURSOR = Regex("^[1-9][0-9]{0,18}$")
        val SEARCH_SPACE = Regex("[\\s\\p{Z}]+")
        val SEARCH_WORD = Regex("[\\p{L}\\p{N}]+")
    }
}
