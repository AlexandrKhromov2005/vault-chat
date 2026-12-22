package io.github.alexandrkhromov2005.vaultchat.core.chat.db

import androidx.paging.PagingSource
import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import androidx.room.Upsert
import io.github.alexandrkhromov2005.vaultchat.core.chat.Frame
import io.github.alexandrkhromov2005.vaultchat.core.chat.ReactionState
import io.github.alexandrkhromov2005.vaultchat.core.chat.Reactions
import io.github.alexandrkhromov2005.vaultchat.core.chat.RoomNotice
import io.github.alexandrkhromov2005.vaultchat.core.chat.Timeline
import kotlinx.coroutines.flow.Flow

/** Upper bound of a single thread read; full thread pagination is outside this phase. */
internal const val THREAD_REPLIES_LIMIT = 200

/**
 * Reads and writes of the chat database. Every change to a room's messages
 * goes through one transaction that reads the stored block, asks [Timeline]
 * what to do and writes the result, so that concurrent pages and live
 * messages cannot break the block.
 */
@Dao
abstract class ChatDao {

    @Query(ROOM_LIST + " ORDER BY r.activity DESC, r.room_id DESC")
    abstract fun roomList(me: String): Flow<List<RoomListItem>>

    @Query(ROOM_LIST + " WHERE r.room_id = :roomId")
    abstract fun roomItem(me: String, roomId: String): Flow<RoomListItem?>

    @Query(
        "SELECT m.*, p.username AS sender_name, (p.user_id IS NOT NULL) AS sender_known, " +
            "CASE WHEN m.thread_root_id IS NULL THEN m.reply_count + (" +
            "SELECT COUNT(*) FROM messages r WHERE r.room_id = m.room_id " +
            "AND r.thread_root_id = m.message_id AND r.sequence > COALESCE(m.last_reply_sequence, 0)" +
            ") ELSE m.reply_count END AS visible_reply_count FROM messages m " +
            "LEFT JOIN profiles p ON p.user_id = m.sender_id WHERE m.room_id = :roomId ORDER BY m.sequence DESC",
    )
    abstract fun messages(roomId: String): PagingSource<Int, MessageItem>

    @Query("SELECT * FROM timelines WHERE room_id = :roomId")
    abstract suspend fun timeline(roomId: String): TimelineEntity?

    @Query("SELECT * FROM timelines WHERE room_id = :roomId")
    abstract fun timelineFlow(roomId: String): Flow<TimelineEntity?>

    @Query("SELECT * FROM rooms WHERE room_id = :roomId")
    abstract suspend fun room(roomId: String): RoomEntity?

    @Query("SELECT * FROM rooms ORDER BY activity DESC, room_id DESC")
    abstract suspend fun rooms(): List<RoomEntity>

    @Query("SELECT * FROM timelines")
    abstract suspend fun timelines(): List<TimelineEntity>

    @Query("SELECT * FROM messages WHERE room_id = :roomId ORDER BY sequence")
    abstract suspend fun storedMessages(roomId: String): List<MessageEntity>

    @Query("SELECT MAX(created_at) FROM messages WHERE room_id = :roomId")
    abstract suspend fun newestMessageTime(roomId: String): Long?

    @Query("SELECT user_id FROM profiles WHERE user_id IN (:userIds)")
    abstract suspend fun knownProfiles(userIds: List<String>): List<String>

    @Query("SELECT * FROM profiles WHERE user_id IN (:userIds)")
    abstract suspend fun profiles(userIds: List<String>): List<ProfileEntity>

    @Query(
        "SELECT DISTINCT m.sender_id FROM messages m LEFT JOIN profiles p ON p.user_id = m.sender_id " +
            "WHERE m.room_id = :roomId AND p.user_id IS NULL",
    )
    abstract suspend fun unknownSenders(roomId: String): List<String>

    @Upsert
    abstract suspend fun upsertProfiles(profiles: List<ProfileEntity>)

    @Query("UPDATE timelines SET last_read = :sequence WHERE room_id = :roomId AND last_read < :sequence")
    abstract suspend fun markRead(roomId: String, sequence: Long)

    @Query("SELECT COALESCE(MAX(activity), 0) FROM rooms")
    protected abstract suspend fun maxActivity(): Long

    @Query("SELECT room_id FROM rooms")
    abstract suspend fun roomIds(): List<String>

    @Upsert
    protected abstract suspend fun upsertRooms(rooms: List<RoomEntity>)

    @Upsert
    protected abstract suspend fun upsertTimeline(timeline: TimelineEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    protected abstract suspend fun insertMessages(messages: List<MessageEntity>)

    @Query("DELETE FROM messages WHERE room_id = :roomId")
    protected abstract suspend fun deleteMessages(roomId: String)

    @Query("DELETE FROM rooms WHERE room_id IN (:roomIds)")
    protected abstract suspend fun deleteRoomBatch(roomIds: List<String>)

    @Query("UPDATE rooms SET activity = :activity, last_message_at = MAX(COALESCE(last_message_at, 0), :at) WHERE room_id = :roomId")
    protected abstract suspend fun bump(roomId: String, activity: Long, at: Long)

    @Query("UPDATE rooms SET activity = :activity WHERE room_id = :roomId")
    protected abstract suspend fun setActivity(roomId: String, activity: Long)

    // The outgoing queue (docs/android/send.md).

    @Query("SELECT * FROM outbox WHERE room_id = :roomId ORDER BY position")
    abstract fun outgoing(roomId: String): Flow<List<OutgoingEntity>>

    @Query("SELECT * FROM outbox WHERE client_message_id = :clientMessageId")
    abstract suspend fun outgoingRow(clientMessageId: String): OutgoingEntity?

    @Query("SELECT * FROM outbox WHERE room_id = :roomId ORDER BY position")
    abstract suspend fun storedOutgoing(roomId: String): List<OutgoingEntity>

    /** Rooms with a message waiting to be sent, the longest waiting first. */
    @Query("SELECT room_id FROM outbox WHERE state = 'queued' GROUP BY room_id ORDER BY MIN(position)")
    abstract suspend fun queuedRooms(): List<String>

    /** The next message of a room to send: the oldest queued one. */
    @Query("SELECT * FROM outbox WHERE room_id = :roomId AND state = 'queued' ORDER BY position LIMIT 1")
    abstract suspend fun nextQueued(roomId: String): OutgoingEntity?

    @Query("SELECT COUNT(*) FROM outbox WHERE state = 'queued'")
    abstract fun queuedCount(): Flow<Int>

    /** Messages the server has not stored, as far as this device knows. */
    @Query("SELECT COUNT(*) FROM outbox WHERE state != 'sent'")
    abstract fun unsentCount(): Flow<Int>

    /** Rooms with messages the server has not stored; they exist only on this device. */
    @Query("SELECT DISTINCT room_id FROM outbox WHERE state != 'sent'")
    abstract suspend fun roomsWithUnsent(): List<String>

    @Query("SELECT COALESCE(MAX(position), 0) FROM outbox")
    protected abstract suspend fun maxPosition(): Long

    @Insert
    protected abstract suspend fun insertOutgoing(row: OutgoingEntity)

    @Query("DELETE FROM outbox WHERE client_message_id = :clientMessageId")
    protected abstract suspend fun deleteOutgoing(clientMessageId: String)

    @Query("UPDATE outbox SET state = 'sent', sequence = :sequence, error = NULL WHERE client_message_id = :clientMessageId AND state = 'queued'")
    protected abstract suspend fun setSent(clientMessageId: String, sequence: Long)

    @Query("UPDATE outbox SET state = 'failed', error = :error WHERE client_message_id = :clientMessageId AND state = 'queued'")
    abstract suspend fun markFailed(clientMessageId: String, error: String)

    /** Deletes a failed message; returns the staged copies of its files, which are now unreferenced. */
    @Transaction
    open suspend fun deleteFailed(clientMessageId: String): List<String> {
        if (outgoingRow(clientMessageId)?.state != OutgoingEntity.FAILED) return emptyList()
        val staged = filesOf(clientMessageId).map { it.staged }
        deleteOutgoing(clientMessageId)
        return staged
    }

    /**
     * Deletes a message that has never been sent: one of its files is not
     * uploaded. Returns the staged copies of its files, or null if it was
     * not deleted.
     */
    @Transaction
    open suspend fun deleteUnsent(clientMessageId: String): List<String>? {
        val row = outgoingRow(clientMessageId) ?: return null
        val files = filesOf(clientMessageId)
        if (row.state == OutgoingEntity.SENT || files.none { it.fileId == null }) return null
        deleteOutgoing(clientMessageId)
        return files.map { it.staged }
    }

    @Query("SELECT * FROM outgoing_files WHERE client_message_id = :clientMessageId ORDER BY position")
    abstract suspend fun filesOf(clientMessageId: String): List<OutgoingFileEntity>

    @Query(
        "SELECT f.* FROM outgoing_files f JOIN outbox o ON o.client_message_id = f.client_message_id " +
            "WHERE o.room_id = :roomId ORDER BY o.position, f.position",
    )
    abstract fun outgoingFiles(roomId: String): Flow<List<OutgoingFileEntity>>

    @Query("SELECT staged FROM outgoing_files")
    abstract suspend fun stagedNames(): List<String>

    @Insert
    protected abstract suspend fun insertOutgoingFiles(files: List<OutgoingFileEntity>)

    /** Called from the upload's writing thread, so it does not suspend. */
    @Query("UPDATE outgoing_files SET maybe_stored = :maybe WHERE client_message_id = :clientMessageId AND position = :position")
    abstract fun setMaybeStored(clientMessageId: String, position: Int, maybe: Boolean)

    @Query("UPDATE outgoing_files SET timeouts = :timeouts WHERE client_message_id = :clientMessageId AND position = :position")
    abstract suspend fun setUploadTimeouts(clientMessageId: String, position: Int, timeouts: Int)

    /** Records an uploaded file; false if its message is gone. */
    @Query(
        "UPDATE outgoing_files SET file_id = :fileId, maybe_stored = 0 " +
            "WHERE client_message_id = :clientMessageId AND position = :position AND file_id IS NULL",
    )
    protected abstract suspend fun updateUploaded(clientMessageId: String, position: Int, fileId: String): Int

    suspend fun setUploaded(clientMessageId: String, position: Int, fileId: String): Boolean =
        updateUploaded(clientMessageId, position, fileId) > 0

    // Changes the key in place, so that the message's files follow it (ON UPDATE CASCADE).
    @Query(
        "UPDATE outbox SET client_message_id = :clientMessageId, position = :position, state = 'queued', error = NULL, " +
            "after_sequence = :afterSequence WHERE client_message_id = :failedId",
    )
    protected abstract suspend fun updateRequeued(failedId: String, clientMessageId: String, position: Long, afterSequence: Long)

    // The user decided to upload again what may already be stored, and on a network that may do better.
    @Query("UPDATE outgoing_files SET maybe_stored = 0, timeouts = 0 WHERE client_message_id = :clientMessageId")
    protected abstract suspend fun resetUploads(clientMessageId: String)

    // A message edited or deleted since it was stored has another text, or
    // none, and is still the queued one (ADR 0016). A row rejected with 409
    // keeps its key but is not this stored message, even after edits or
    // deletion (the error column is nullable, so compare it null-safely).
    @Query(
        "SELECT m.* FROM messages m JOIN outbox o ON m.room_id = o.room_id " +
            "AND m.client_message_id = o.client_message_id AND m.sender_id = o.sender_id " +
            "AND (m.text = o.text OR m.revision > 0) WHERE o.room_id = :roomId " +
            "AND (o.state != 'failed' OR o.error IS NULL OR o.error != 'conflict')",
    )
    protected abstract suspend fun storedCopiesOfQueued(roomId: String): List<MessageEntity>

    @Query(
        "DELETE FROM outbox WHERE room_id = :roomId AND state = 'sent' " +
            "AND sequence <= (SELECT newest FROM timelines t WHERE t.room_id = outbox.room_id)",
    )
    protected abstract suspend fun deleteSentInBlock(roomId: String)

    /**
     * Deletes the rows of a room that its stored block now shows: those that a
     * stored message of their sender matches as a whole, and sent rows within
     * or below the block. The key alone is not enough: keys are per sender,
     * and another member may use the same one; and a stored message with the
     * same key but another text or other files (the server's 409) shows only
     * that this message was not stored. One that was edited or deleted is
     * the queued message whatever it holds now: the server answers a repeat
     * of its send with it as it is (ADR 0016).
     */
    private suspend fun resolveOutgoing(roomId: String) {
        for (message in storedCopiesOfQueued(roomId)) {
            if (message.revision > 0 || message.hasFiles(filesOf(message.clientMessageId))) deleteOutgoing(message.clientMessageId)
        }
        deleteSentInBlock(roomId)
    }

    @Query("SELECT EXISTS (SELECT 1 FROM rooms_listed)")
    protected abstract suspend fun roomsListed(): Boolean

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    protected abstract suspend fun insertRoomsListed(listed: RoomsListedEntity)

    /**
     * Stores a room listing in its order, above every stored room; their
     * activity is assigned here. With [complete], rooms that are not listed
     * are deleted with their messages; returns their IDs.
     *
     * A dialog in the listing that an earlier complete listing did not have was
     * opened with the user since: all of it is unread. An empty block says so
     * for as long as the room takes to load, and however often that fails. What
     * the first listing of a device finds is history, and counts as read when
     * it loads (Timeline.latest), as does a channel the user was added to.
     */
    @Transaction
    open suspend fun storeRoomList(rooms: List<RoomEntity>, complete: Boolean): List<String> {
        val before = roomIds()
        val base = maxActivity() + rooms.size + 1
        val stored = rooms.mapIndexed { index, room -> room.copy(activity = base - index) }
        upsertRooms(stored)
        if (roomsListed()) {
            stored.filter { it.kind == RoomEntity.DIRECT && it.roomId !in before }
                .forEach { upsertTimeline(TimelineEntity(it.roomId, newest = 0, oldest = 1, lastRead = 0)) }
        }
        if (!complete) return emptyList()
        insertRoomsListed(RoomsListedEntity())
        val listed = stored.mapTo(HashSet()) { it.roomId }
        // A listing may miss a room that moved meanwhile; a room with unsent
        // messages is deleted only once the server confirms it (ChatSync).
        val unsent = roomsWithUnsent().toSet()
        val removed = before.filter { it !in listed && it !in unsent }
        deleteRooms(removed)
        return removed
    }

    /** Adds a single room at the top of the list, keeping its stored timeline. */
    @Transaction
    open suspend fun addRoom(room: RoomEntity) {
        upsertRooms(listOf(room.copy(activity = maxActivity() + 1)))
    }

    /**
     * Queues plaintext at the end of the queue and moves its room to the top
     * of the list; false if the stored room does not have the plain mode.
     */
    @Transaction
    open suspend fun enqueue(row: OutgoingEntity, files: List<OutgoingFileEntity> = emptyList()): Boolean {
        if (room(row.roomId)?.encryptionMode != "plain") return false
        insertOutgoing(
            row.copy(
                position = maxPosition() + 1,
                state = OutgoingEntity.QUEUED,
                sequence = null,
                error = null,
                afterSequence = timeline(row.roomId)?.newest ?: 0,
            ),
        )
        if (files.isNotEmpty()) insertOutgoingFiles(files.map { it.copy(clientMessageId = row.clientMessageId) })
        setActivity(row.roomId, maxActivity() + 1)
        return true
    }

    /** Records that the server stored a queued message as [sequence]. */
    @Transaction
    open suspend fun markSent(roomId: String, clientMessageId: String, sequence: Long) {
        setSent(clientMessageId, sequence)
        resolveOutgoing(roomId)
    }

    /**
     * Queues a failed message again at the end of the queue, under
     * [clientMessageId] (its own key, or a new one after a conflict).
     * Returns false if the row is not failed any more.
     */
    @Transaction
    open suspend fun requeue(failedId: String, clientMessageId: String): Boolean {
        val row = outgoingRow(failedId)?.takeIf { it.state == OutgoingEntity.FAILED } ?: return false
        updateRequeued(failedId, clientMessageId, maxPosition() + 1, timeline(row.roomId)?.newest ?: 0)
        resetUploads(clientMessageId)
        return true
    }

    open suspend fun deleteRooms(roomIds: List<String>) {
        // SQLite limits the number of bound parameters.
        roomIds.chunked(500).forEach { deleteRoomBatch(it) }
    }

    /**
     * Applies the latest history page; false if the room is not stored.
     * [readThrough] is what counts as read on a first load (see Timeline.latest).
     */
    @Transaction
    open suspend fun applyLatest(roomId: String, page: List<MessageEntity>, readThrough: Long? = null): Boolean {
        if (room(roomId) == null) return false
        Timeline.latest(roomId, timeline(roomId), page, readThrough)?.let { write(roomId, it) }
        mergeChanges(roomId, page)
        mergeThreadMetadata(roomId, page)
        return true
    }

    /** The result of [applyFollowing]. */
    enum class Following { APPLIED, GAP, NOT_LOADED, UNKNOWN_ROOM }

    /**
     * Applies messages that follow the stored block, oldest first. With
     * [live], the room also moves to the top of the list, since it has new
     * activity whether or not the messages could be stored.
     */
    @Transaction
    open suspend fun applyFollowing(roomId: String, messages: List<MessageEntity>, live: Boolean): Following {
        if (room(roomId) == null) return Following.UNKNOWN_ROOM
        if (live && messages.isNotEmpty()) bump(roomId, maxActivity() + 1, messages.maxOf { it.createdAt })
        val block = timeline(roomId) ?: return Following.NOT_LOADED
        val extension = Timeline.extend(block, messages)
        extension.update?.let { write(roomId, it) }
        mergeChanges(roomId, messages)
        mergeThreadMetadata(roomId, messages)
        return if (extension.gap) Following.GAP else Following.APPLIED
    }

    /** Applies an older history page; false if it no longer fits the block. */
    @Transaction
    open suspend fun applyOlder(roomId: String, page: List<MessageEntity>): Boolean {
        val update = Timeline.older(timeline(roomId), page) ?: return false
        write(roomId, update)
        mergeChanges(roomId, page)
        return true
    }

    /**
     * Replaces the stored block with the contiguous context page starting at
     * [target] (oldest first). Other rooms and the outbox are untouched; the
     * existing write resolves outgoing rows as usual.
     */
    @Transaction
    open suspend fun applyContext(roomId: String, target: Long, page: List<MessageEntity>): Boolean {
        if (room(roomId) == null) return false
        val update = Timeline.context(roomId, timeline(roomId), target, page) ?: return false
        write(roomId, update)
        mergeChanges(roomId, page)
        return true
    }

    // Reactions (docs/android/sync.md).

    @Query("SELECT message_id, reactions, reactions_version FROM messages WHERE room_id = :roomId AND message_id IN (:messageIds)")
    protected abstract suspend fun storedReactions(roomId: String, messageIds: List<String>): List<StoredReactions>

    /**
     * Stores [reactions] at [version] unless the stored reactions are newer,
     * or the same. A read of the server at the stored version may still
     * differ in the user's own reactions, which an event does not carry: the
     * read is right. A deleted message has no reactions, and a reaction
     * committed before the deletion that arrives after it adds none.
     */
    @Query(
        "UPDATE messages SET reactions = :reactions, reactions_version = :version " +
            "WHERE room_id = :roomId AND message_id = :messageId AND deleted_at IS NULL " +
            "AND (reactions_version < :version OR (reactions_version = :version AND reactions != :reactions))",
    )
    protected abstract suspend fun updateReactions(roomId: String, messageId: String, reactions: String, version: Long): Int

    @Query("SELECT EXISTS (SELECT 1 FROM messages WHERE room_id = :roomId AND message_id = :messageId)")
    abstract suspend fun hasMessage(roomId: String, messageId: String): Boolean

    @Query("SELECT message_id FROM messages WHERE room_id = :roomId AND message_id IN (:messageIds)")
    abstract suspend fun storedMessageIds(roomId: String, messageIds: List<String>): List<String>

    /** Applies a `reaction.updated` event to a stored message; false if nothing changed. */
    @Transaction
    open suspend fun applyReactionEvent(event: Frame.ReactionUpdated, me: String): Boolean {
        val stored = storedReactions(event.roomId, listOf(event.messageId)).singleOrNull() ?: return false
        val state = ReactionState(Reactions.decode(stored.reactions), stored.reactionsVersion)
        val next = Reactions.afterEvent(state, event, me) ?: return false
        return updateReactions(event.roomId, event.messageId, Reactions.encode(next.reactions), next.version) > 0
    }

    /**
     * Stores a message's reactions read from the server (as [Reactions.encode]
     * writes them), unless the stored ones are newer or the same; false if
     * nothing changed.
     */
    open suspend fun applyReactions(roomId: String, messageId: String, reactions: String, version: Long): Boolean =
        updateReactions(roomId, messageId, reactions, version) > 0

    // Edits and deletion (docs/android/sync.md).

    @Query("SELECT * FROM messages WHERE room_id = :roomId AND message_id = :messageId")
    abstract suspend fun message(roomId: String, messageId: String): MessageEntity?

    @Query("SELECT * FROM messages WHERE room_id = :roomId AND message_id = :messageId")
    abstract fun messageFlow(roomId: String, messageId: String): Flow<MessageEntity?>

    /**
     * Stores the text, files and times of [revision] unless the stored copy
     * has that revision or a newer one. A tombstone also drops the reactions,
     * and is final: deletion is the last change of a message.
     */
    @Query(
        "UPDATE messages SET text = :text, attachments = :attachments, revision = :revision, edited_at = :editedAt, " +
            "deleted_at = :deletedAt, reactions = CASE WHEN :deletedAt IS NULL THEN reactions ELSE '' END " +
            "WHERE room_id = :roomId AND message_id = :messageId AND deleted_at IS NULL AND revision < :revision",
    )
    protected abstract suspend fun updateContent(
        roomId: String,
        messageId: String,
        text: String,
        attachments: String,
        revision: Long,
        editedAt: Long?,
        deletedAt: Long?,
    ): Int

    private suspend fun updateContent(message: MessageEntity): Boolean = updateContent(
        message.roomId, message.messageId, message.text, message.attachments, message.revision, message.editedAt, message.deletedAt,
    ) > 0

    /**
     * Applies a `message.updated` event to a stored message: its text, files
     * and times, which the event carries without reactions. False if nothing
     * changed: the message is not stored, or its stored revision is the same
     * or newer.
     */
    open suspend fun applyMessageUpdate(message: MessageEntity): Boolean = updateContent(message)

    /**
     * Stores a message read from the server, such as the answer to an edit or
     * a message read again, by its revision and its reactions by their
     * version; false if nothing changed.
     */
    @Transaction
    open suspend fun applyChangedMessage(message: MessageEntity): Boolean {
        val content = updateContent(message)
        val reactions = message.reactionsVersion > 0 &&
            updateReactions(message.roomId, message.messageId, message.reactions, message.reactionsVersion) > 0
        return content || reactions
    }

    /**
     * The room's unread messages of others that its notification showing now
     * may still show, oldest first: those it originally showed (from [from])
     * up to what it has shown, without deleted ones (Notifier.refresh).
     */
    open suspend fun shownNotice(me: String, roomId: String, shown: Int, from: Long = 0): List<NoticeItem> =
        stillShown(me, roomId, from, shown).asReversed()

    @Query(
        "SELECT " + NOTICE_COLUMNS + " FROM messages m " + NOTICE_JOINS + " JOIN notified n ON n.room_id = m.room_id " +
            "WHERE m.room_id = :roomId AND m.sender_id != :me AND m.sequence > t.last_read AND m.sequence >= :from " +
            "AND m.sequence <= n.sequence AND m.deleted_at IS NULL ORDER BY m.sequence DESC LIMIT :limit",
    )
    protected abstract suspend fun stillShown(me: String, roomId: String, from: Long, limit: Int): List<NoticeItem>

    // Threads (issue #191). Replies are ordinary messages with thread_root_id;
    // these reads never affect room sequence, history, catch-up or pagination.

    @Query("SELECT * FROM messages WHERE room_id = :roomId AND message_id = :messageId LIMIT 1")
    abstract suspend fun threadRoot(roomId: String, messageId: String): MessageEntity?

    @Query("SELECT * FROM messages WHERE room_id = :roomId AND message_id = :messageId LIMIT 1")
    abstract fun threadRootFlow(roomId: String, messageId: String): Flow<MessageEntity?>

    @Query(
        "SELECT * FROM messages WHERE room_id = :roomId AND thread_root_id = :threadRootId " +
            "ORDER BY sequence ASC LIMIT :limit",
    )
    protected abstract suspend fun threadRepliesBounded(
        roomId: String,
        threadRootId: String,
        limit: Int,
    ): List<MessageEntity>

    @Query(
        "SELECT * FROM messages WHERE room_id = :roomId AND thread_root_id = :threadRootId " +
            "ORDER BY sequence ASC LIMIT :limit",
    )
    protected abstract fun threadRepliesFlowBounded(
        roomId: String,
        threadRootId: String,
        limit: Int,
    ): Flow<List<MessageEntity>>

    open suspend fun threadReplies(roomId: String, threadRootId: String): List<MessageEntity> =
        threadReplies(roomId, threadRootId, THREAD_REPLIES_LIMIT)

    open suspend fun threadReplies(roomId: String, threadRootId: String, limit: Int): List<MessageEntity> {
        require(limit in 1..THREAD_REPLIES_LIMIT) { "limit must be in 1..$THREAD_REPLIES_LIMIT" }
        return threadRepliesBounded(roomId, threadRootId, limit)
    }

    open fun threadRepliesFlow(roomId: String, threadRootId: String): Flow<List<MessageEntity>> =
        threadRepliesFlow(roomId, threadRootId, THREAD_REPLIES_LIMIT)

    open fun threadRepliesFlow(roomId: String, threadRootId: String, limit: Int): Flow<List<MessageEntity>> {
        require(limit in 1..THREAD_REPLIES_LIMIT) { "limit must be in 1..$THREAD_REPLIES_LIMIT" }
        return threadRepliesFlowBounded(roomId, threadRootId, limit)
    }

    @Query(
        "SELECT message_id, thread_root_id, reply_count, last_reply_sequence, last_reply_at " +
            "FROM messages WHERE room_id = :roomId AND message_id IN (:messageIds)",
    )
    protected abstract suspend fun storedThreadMetadata(roomId: String, messageIds: List<String>): List<StoredThreadMetadata>

    /**
     * Merges thread metadata: the root link is set once and the reply tuple
     * (count, last reply sequence and last reply time) is replaced as a whole
     * only by a higher reply count. Content, revision and deletion stay with
     * [updateContent].
     */
    @Query(
        "UPDATE messages SET " +
            "thread_root_id = CASE WHEN thread_root_id IS NULL THEN :threadRootId ELSE thread_root_id END, " +
            "reply_count = CASE WHEN :replyCount > reply_count THEN :replyCount ELSE reply_count END, " +
            "last_reply_sequence = CASE WHEN :replyCount > reply_count THEN :lastReplySequence ELSE last_reply_sequence END, " +
            "last_reply_at = CASE WHEN :replyCount > reply_count THEN :lastReplyAt ELSE last_reply_at END " +
            "WHERE room_id = :roomId AND message_id = :messageId AND (" +
            "(thread_root_id IS NULL AND :threadRootId IS NOT NULL) OR " +
            ":replyCount > reply_count)",
    )
    protected abstract suspend fun updateThreadMetadata(
        roomId: String,
        messageId: String,
        threadRootId: String?,
        replyCount: Long,
        lastReplySequence: Long?,
        lastReplyAt: Long?,
    ): Int

    // Rosters (docs/android/rooms.md).

    @Query(
        "SELECT mb.user_id, p.username, (p.user_id IS NOT NULL) AS known FROM members mb " +
            "LEFT JOIN profiles p ON p.user_id = mb.user_id WHERE mb.room_id = :roomId ORDER BY mb.user_id",
    )
    abstract fun members(roomId: String): Flow<List<MemberItem>>

    @Query(NOTICE_ROOMS)
    abstract fun noticeRoomsFlow(me: String): Flow<List<NoticeRoom>>

    @Query(NOTICE_ROOMS)
    protected abstract suspend fun noticeRooms(me: String): List<NoticeRoom>

    @Query(
        "SELECT " + NOTICE_COLUMNS + " FROM messages m " + NOTICE_JOINS +
            "WHERE m.room_id = :roomId AND m.sender_id != :me AND m.sequence > t.last_read AND m.deleted_at IS NULL " +
            "ORDER BY m.sequence DESC LIMIT :limit",
    )
    protected abstract suspend fun newestUnread(me: String, roomId: String, limit: Int): List<NoticeItem>

    /**
     * The notices of the rooms with messages that no notification has shown,
     * each with up to [shown] of the room's newest unread messages, oldest first:
     * a notice replaces the room's previous one, so it also repeats what that one
     * showed and is still unread. They count as shown from here on, all of them
     * or, when this fails, none. With [waitForNames], a room with a sender whose
     * profile is not stored yet stays for a later call.
     */
    @Transaction
    open suspend fun takeNotices(me: String, shown: Int, waitForNames: Boolean = false): List<RoomNotice> {
        val rooms = noticeRooms(me).associate { room ->
            room to RoomNotice(room.roomId, newestUnread(me, room.roomId, shown).asReversed())
        }.filterValues { notice -> !waitForNames || notice.messages.all { it.senderKnown } }
        markNotified(rooms.keys.associate { it.roomId to it.newest })
        return rooms.values.toList()
    }

    // Two statements, not an upsert: API 26 to 29 have SQLite older than 3.24.
    @Query(
        "INSERT OR IGNORE INTO notified (room_id, sequence) " +
            "SELECT :roomId, :sequence WHERE EXISTS (SELECT 1 FROM rooms WHERE room_id = :roomId)",
    )
    protected abstract suspend fun insertNotified(roomId: String, sequence: Long)

    @Query("UPDATE notified SET sequence = MAX(sequence, :sequence) WHERE room_id = :roomId")
    protected abstract suspend fun raiseNotified(roomId: String, sequence: Long)

    /** Records what notifications have shown, for all of [newest]'s rooms or for none. */
    @Transaction
    open suspend fun markNotified(newest: Map<String, Long>) {
        newest.forEach { (roomId, sequence) ->
            insertNotified(roomId, sequence)
            raiseNotified(roomId, sequence)
        }
    }

    @Query("SELECT * FROM files WHERE file_id = :fileId")
    abstract fun file(fileId: String): Flow<FileEntity?>

    @Query("SELECT * FROM files WHERE file_id = :fileId")
    abstract suspend fun fileRow(fileId: String): FileEntity?

    /** Stores a file's metadata unless the room is gone; returns whether it is stored. */
    @Transaction
    open suspend fun storeFile(file: FileEntity): Boolean {
        if (room(file.roomId) == null) return false
        insertFile(file)
        return true
    }

    // Files never change, so a stored row stays as it is.
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    protected abstract suspend fun insertFile(file: FileEntity)

    @Query("SELECT * FROM rosters WHERE room_id = :roomId")
    abstract fun rosterFlow(roomId: String): Flow<RosterEntity?>

    @Query("SELECT user_id FROM members WHERE room_id = :roomId ORDER BY user_id")
    abstract suspend fun memberIds(roomId: String): List<String>

    @Query("DELETE FROM members WHERE room_id = :roomId")
    protected abstract suspend fun deleteMembers(roomId: String)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    protected abstract suspend fun insertMembers(members: List<MemberEntity>)

    @Upsert
    protected abstract suspend fun upsertRoster(roster: RosterEntity)

    /** Adds a member to a stored roster; a room without one stays without. */
    @Query(
        "INSERT OR IGNORE INTO members (room_id, user_id, joined_at) " +
            "SELECT :roomId, :userId, NULL WHERE EXISTS (SELECT 1 FROM rosters WHERE room_id = :roomId)",
    )
    abstract suspend fun addMember(roomId: String, userId: String)

    @Query("DELETE FROM members WHERE room_id = :roomId AND user_id = :userId")
    abstract suspend fun removeMember(roomId: String, userId: String)

    /** Replaces the stored roster of a room; false if the room is not stored. */
    @Transaction
    open suspend fun storeRoster(roomId: String, members: List<MemberEntity>, complete: Boolean): Boolean {
        if (room(roomId) == null) return false
        deleteMembers(roomId)
        members.chunked(500).forEach { insertMembers(it) }
        upsertRoster(RosterEntity(roomId, complete))
        return true
    }

    /**
     * Takes the reactions of messages that a page repeats from the stored
     * block: reactions change without a new sequence, so the block leaves
     * such messages out of its update. So do edits and deletions (ADR 0016),
     * which go first, so that a tombstone's reactions stay empty.
     */
    private suspend fun mergeChanges(roomId: String, page: List<MessageEntity>) {
        for (message in page) {
            if (message.revision > 0) updateContent(message)
            if (message.reactionsVersion > 0) updateReactions(roomId, message.messageId, message.reactions, message.reactionsVersion)
        }
    }

    /** Applies thread metadata of repeated messages without touching room sequencing. */
    private suspend fun mergeThreadMetadata(roomId: String, page: List<MessageEntity>) {
        for (message in page) {
            if (message.threadRootId != null || message.replyCount > 0 ||
                message.lastReplySequence != null || message.lastReplyAt != null
            ) {
                updateThreadMetadata(
                    roomId,
                    message.messageId,
                    message.threadRootId,
                    message.replyCount,
                    message.lastReplySequence,
                    message.lastReplyAt,
                )
            }
        }
    }

    /**
     * Writes an update of the stored block. A block that replaces the stored
     * one keeps what of its messages is newer than the page's: a revision or
     * a tombstone, reactions, and the thread metadata.
     */
    private suspend fun write(roomId: String, update: Timeline.Update) {
        val storedAgainstPage = if (update.replace) {
            val inserted = update.insert.associateBy { it.messageId }
            storedCopies(roomId, inserted.keys.toList()).map { it to inserted.getValue(it.messageId) }
        } else {
            emptyList()
        }
        // A stored tombstone is final even over a higher page revision, so it
        // replaces the page's copy and keeps no reactions.
        val tombstones = storedAgainstPage
            .filter { it.first.deletedAt != null }
            .associate { it.first.messageId to it.first.copy(reactions = "") }
        val kept = storedAgainstPage
            .filter { (stored, page) ->
                stored.deletedAt == null && (stored.revision > page.revision || stored.reactionsVersion > page.reactionsVersion)
            }
            .map { it.first }
        val newerThreads = if (update.replace) {
            val ids = update.insert.map { it.messageId }
            if (ids.isEmpty()) emptyList() else storedThreadMetadata(roomId, ids)
        } else {
            emptyList()
        }
        val messagesToInsert = if (tombstones.isEmpty()) {
            update.insert
        } else {
            update.insert.map { tombstones[it.messageId] ?: it }
        }
        if (update.replace) deleteMessages(roomId)
        upsertTimeline(update.timeline)
        insertMessages(messagesToInsert)
        for (stored in kept) {
            updateContent(stored)
            updateReactions(roomId, stored.messageId, stored.reactions, stored.reactionsVersion)
        }
        mergeThreadMetadata(roomId, update.insert)
        for (storedThread in newerThreads) {
            updateThreadMetadata(
                roomId,
                storedThread.messageId,
                storedThread.threadRootId,
                storedThread.replyCount,
                storedThread.lastReplySequence,
                storedThread.lastReplyAt,
            )
        }
        resolveOutgoing(roomId)
    }

    @Query("SELECT * FROM messages WHERE room_id = :roomId AND message_id IN (:messageIds)")
    protected abstract suspend fun storedCopies(roomId: String, messageIds: List<String>): List<MessageEntity>

    private companion object {
        // The room's preview from the outbox: its last row, if it is queued or
        // sent, or failed with no message stored after it was queued. Local and
        // server clocks differ, so sequences decide, not times.
        const val PREVIEWED = "o.room_id = r.room_id AND (o.state != 'failed' OR o.after_sequence >= COALESCE(t.newest, 0)) " +
            "ORDER BY o.position DESC LIMIT 1"

        // Rooms with unread messages of others that no notification has shown.
        // The join with profiles makes a name that arrives wake the observers.
        // Deleted messages never alert (ADR 0016).
        const val NOTICE_ROOMS = "SELECT m.room_id, MAX(m.sequence) AS newest FROM messages m " +
            "JOIN timelines t ON t.room_id = m.room_id JOIN rooms r ON r.room_id = m.room_id " +
            "LEFT JOIN notified n ON n.room_id = m.room_id LEFT JOIN profiles p ON p.user_id = m.sender_id " +
            "WHERE m.sender_id != :me AND m.sequence > t.last_read AND m.sequence > COALESCE(n.sequence, 0) " +
            "AND m.deleted_at IS NULL GROUP BY m.room_id ORDER BY m.room_id LIMIT 200"

        // What a notification shows of a message.
        const val NOTICE_COLUMNS = "m.room_id, m.sequence, m.sender_id, p.username AS sender_name, " +
            "(p.user_id IS NOT NULL) AS sender_known, m.text, m.attachments, m.created_at, r.kind AS room_kind, " +
            "r.name AS room_name, rp.username AS peer_name"

        const val NOTICE_JOINS = "JOIN timelines t ON t.room_id = m.room_id JOIN rooms r ON r.room_id = m.room_id " +
            "LEFT JOIN profiles p ON p.user_id = m.sender_id LEFT JOIN profiles rp ON rp.user_id = r.peer_id "

        const val ROOM_LIST = "SELECT r.*, p.username AS peer_name, m.text AS last_text, m.sender_id AS last_sender_id, " +
            "m.attachments AS last_attachments, m.created_at AS last_created_at, " +
            "(m.deleted_at IS NOT NULL) AS last_deleted, " +
            "(SELECT COUNT(*) FROM messages u WHERE u.room_id = r.room_id AND u.sequence > t.last_read " +
            "AND u.sender_id != :me AND u.deleted_at IS NULL) AS unread, " +
            "COALESCE(t.oldest > t.last_read + 1, 0) AS unread_more, " +
            "(SELECT o.text FROM outbox o WHERE " + PREVIEWED + ") AS pending_text, " +
            "(SELECT o.state FROM outbox o WHERE " + PREVIEWED + ") AS pending_state, " +
            "(SELECT o.created_at FROM outbox o WHERE " + PREVIEWED + ") AS pending_created_at, " +
            "(SELECT COUNT(*) FROM outgoing_files f WHERE f.client_message_id = " +
            "(SELECT o.client_message_id FROM outbox o WHERE " + PREVIEWED + ")) AS pending_files " +
            "FROM rooms r LEFT JOIN timelines t ON t.room_id = r.room_id " +
            "LEFT JOIN messages m ON m.room_id = r.room_id AND m.sequence = t.newest " +
            "LEFT JOIN profiles p ON p.user_id = r.peer_id"
    }
}
