package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MemberEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomEntity
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.MemberPage
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageDto
import io.github.alexandrkhromov2005.vaultchat.core.net.MessagePage
import io.github.alexandrkhromov2005.vaultchat.core.net.RoomDto
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException

// Checks of what the Gateway returns, before anything is stored. Messages of
// a room are numbered without gaps (docs/chat/messages.md), so a page whose
// sequences are not consecutive, or that belongs to another room, is not
// what the API describes and is rejected as a whole.

private val UUID = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

/** The Gateway's limits on a message (docs/api/gateway.yaml). */
const val MAX_TEXT_CODE_POINTS = 4096
const val MAX_ATTACHMENTS = 5

fun isUuid(value: String): Boolean = UUID.matches(value)

internal fun invalid(reason: String): ApiException = ApiException(200, ApiException.INVALID_RESPONSE, reason)

private fun uuid(value: String, field: String): String = value.takeIf(::isUuid) ?: throw invalid("$field is not a UUID")

/**
 * Microseconds since the epoch of an RFC 3339 time. The server's times have
 * microseconds, and two messages may fall in the same millisecond, so a
 * coarser unit would make them look equally new.
 */
fun parseMicros(value: String): Long? = try {
    val instant = OffsetDateTime.parse(value).toInstant()
    Math.addExact(Math.multiplyExact(instant.epochSecond, 1_000_000L), instant.nano / 1_000L)
} catch (e: DateTimeParseException) {
    null
} catch (e: ArithmeticException) {
    null
}

private fun time(value: String, field: String): Long = parseMicros(value) ?: throw invalid("$field is not a time")

internal fun MessageDto.toEntity(expectedRoomId: String): MessageEntity {
    if (roomId != expectedRoomId) throw invalid("message of another room")
    if (sequence < 1) throw invalid("sequence below 1")
    if (text.codePointCount(0, text.length) > MAX_TEXT_CODE_POINTS) throw invalid("text too long")
    val attachments = attachmentIds.orEmpty()
    if (attachments.size > MAX_ATTACHMENTS) throw invalid("too many attachments")
    if (replyCount < 0) throw invalid("reply_count below 0")
    if (revision < 0) throw invalid("revision below 0")
    if (lastReplySequence != null && lastReplySequence < 1) throw invalid("last_reply_sequence below 1")
    val threadRootId = threadRootId?.let { uuid(it, "thread_root_id") }
    val edited = editedAt?.let { time(it, "edited_at") }
    val deleted = deletedAt?.let { time(it, "deleted_at") }
    // Every edit and the deletion raise the revision (ADR 0016); a change
    // without one could never replace the stored copy it changes.
    if ((edited != null || deleted != null) && revision < 1) throw invalid("change without a revision")
    val tombstone = deleted != null
    return MessageEntity(
        roomId = roomId,
        sequence = sequence,
        messageId = uuid(messageId, "message_id"),
        senderId = uuid(senderId, "sender_id"),
        clientMessageId = uuid(clientMessageId, "client_message_id"),
        // A tombstone keeps nothing of the message, whatever came with it.
        text = if (tombstone) "" else text,
        attachments = if (tombstone) "" else attachments.joinToString(",") { uuid(it, "attachment_id") },
        createdAt = time(createdAt, "created_at"),
        reactions = if (tombstone) "" else Reactions.encode(Reactions.known(reactions)),
        reactionsVersion = reactionsVersion,
        revision = revision,
        editedAt = edited,
        threadRootId = threadRootId,
        replyCount = replyCount,
        lastReplySequence = lastReplySequence,
        lastReplyAt = lastReplyAt?.let { time(it, "last_reply_at") },
        deletedAt = deleted,
    )
}

/**
 * A history page, newest first, read with [cursor] (null for the latest
 * page): consecutive sequences below the cursor.
 */
internal fun historyPage(roomId: String, cursor: Long?, limit: Int, page: MessagePage): List<MessageEntity> {
    val messages = page.messages.map { it.toEntity(roomId) }
    if (messages.size > limit) throw invalid("page over its limit")
    messages.zipWithNext().forEach { (newer, older) ->
        if (older.sequence != newer.sequence - 1) throw invalid("history is not consecutive")
    }
    if (cursor != null && messages.isNotEmpty() && messages.first().sequence >= cursor) {
        throw invalid("history page not before its cursor")
    }
    return messages
}

private val SEARCH_CURSOR = Regex("^[1-9][0-9]{0,18}$")

/**
 * A search page, newest first: at most [limit] messages of [roomId], strictly
 * descending sequences, all before [cursor] when continuing, and a canonical
 * cursor that is the last returned result when another page follows.
 */
internal fun searchPage(roomId: String, cursor: String, limit: Int, page: MessagePage): MessageSearchPage {
    val messages = page.messages.map { it.toEntity(roomId) }
    if (messages.size > limit) throw invalid("search page over its limit")
    messages.zipWithNext().forEach { (newer, older) ->
        if (older.sequence >= newer.sequence) throw invalid("search results are not newest first")
    }
    val before = cursor.takeIf { it.isNotEmpty() }?.let { value ->
        if (!SEARCH_CURSOR.matches(value)) throw invalid("search cursor is not canonical")
        value.toLongOrNull() ?: throw invalid("search cursor is not canonical")
    }
    if (before != null && messages.any { it.sequence >= before }) throw invalid("search page not before its cursor")
    val next = page.nextCursor
    if (next.isNotEmpty()) {
        if (!SEARCH_CURSOR.matches(next)) throw invalid("search cursor is not canonical")
        if (messages.isEmpty()) throw invalid("empty search page with a cursor")
        if (next.toLongOrNull() != messages.last().sequence) throw invalid("search cursor is not the last result")
    }
    return MessageSearchPage(messages, next)
}

/**
 * A catch-up page, oldest first: consecutive sequences starting right after
 * [after]. Returns the messages and whether more pages follow.
 */
internal fun catchUpPage(roomId: String, after: Long, limit: Int, page: MessagePage): Pair<List<MessageEntity>, Boolean> {
    val messages = page.messages.map { it.toEntity(roomId) }
    if (messages.size > limit) throw invalid("page over its limit")
    messages.forEachIndexed { index, message ->
        if (message.sequence != after + 1 + index) throw invalid("catch-up is not consecutive")
    }
    val more = page.nextCursor.isNotEmpty()
    // A page that promises more but brings nothing would never end.
    if (more && messages.isEmpty()) throw invalid("empty catch-up page with a cursor")
    return messages to more
}

/** A room as stored for [me], placed at [activity] in the room list. */
internal fun RoomDto.toEntity(me: String, activity: Long): RoomEntity {
    val participants = participantIds.orEmpty().map { uuid(it, "participant_id") }
    return RoomEntity(
        roomId = uuid(roomId, "room_id"),
        kind = kind,
        name = name,
        ownerId = ownerId?.let { uuid(it, "owner_id") },
        isPrivate = private,
        createdAt = time(createdAt, "created_at"),
        peerId = if (kind == RoomEntity.DIRECT) participants.firstOrNull { it != me } else null,
        lastMessageAt = lastMessageAt?.let { time(it, "last_message_at") },
        activity = activity,
        encryptionMode = encryptionMode,
    )
}

/**
 * A page of a room's members read after [cursor] (null for the first page):
 * user IDs in strictly ascending order, all after the cursor, and a cursor
 * for the next page that is the last ID of this one. Returns the members and
 * the next cursor, or null at the end.
 */
internal fun memberPage(roomId: String, cursor: String?, limit: Int, page: MemberPage): Pair<List<MemberEntity>, String?> {
    if (page.members.size > limit) throw invalid("member page over its limit")
    val members = page.members.map { MemberEntity(roomId, uuid(it.userId, "user_id"), time(it.joinedAt, "joined_at")) }
    // The server sends lowercase canonical UUIDs, which sort like its UUIDs;
    // another case would let one user pass as two.
    if (members.any { it.userId != it.userId.lowercase() }) throw invalid("user_id is not lowercase")
    val ids = listOfNotNull(cursor) + members.map { it.userId }
    ids.zipWithNext().forEach { (before, after) ->
        if (after <= before) throw invalid("members are not in ascending order after the cursor")
    }
    val next = page.nextCursor.ifEmpty { null }
    if (next != null && next != members.lastOrNull()?.userId) throw invalid("member cursor is not the last member")
    return members to next
}
