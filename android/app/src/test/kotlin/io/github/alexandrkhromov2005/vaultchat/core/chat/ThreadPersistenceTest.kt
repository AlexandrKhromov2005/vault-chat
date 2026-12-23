package io.github.alexandrkhromov2005.vaultchat.core.chat

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.paging.PagingSource
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDao
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDatabase
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDatabases
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageItem
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomEntity
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageDto
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import java.io.File

@RunWith(SharedNativeRobolectricTestRunner::class)
class ThreadPersistenceTest {
    private val room = "00000000-0000-4000-8000-000000000001"
    private val otherRoom = "00000000-0000-4000-8000-000000000002"
    private val rootId = "00000000-0000-4000-8000-000000000010"
    private val peer = "00000000-0000-4000-8000-0000000000bb"
    private val time = "2026-10-27T12:00:00.123456789Z"
    private val micros = 1793102400123456L

    private fun dto(sequence: Long = 5) = MessageDto(
        messageId = "00000000-0000-4000-8000-%012d".format(sequence),
        roomId = room,
        senderId = peer,
        clientMessageId = "00000000-0000-4000-9000-%012d".format(sequence),
        text = "reply",
        sequence = sequence,
        createdAt = time,
    )

    private fun rejected(block: () -> Unit) {
        try {
            block()
            fail("accepted")
        } catch (e: ApiException) {
            assertEquals(ApiException.INVALID_RESPONSE, e.code)
        }
    }

    @Test
    fun mapperMapsThreadFieldsAndTimestamps() {
        val entity = dto().copy(
            threadRootId = rootId,
            replyCount = 3,
            lastReplySequence = 9,
            lastReplyAt = time,
            deletedAt = time,
            revision = 2,
        ).toEntity(room)

        assertEquals(rootId, entity.threadRootId)
        assertEquals(3L, entity.replyCount)
        assertEquals(9L, entity.lastReplySequence)
        assertEquals(micros, entity.lastReplyAt)
        assertEquals(micros, entity.deletedAt)
        assertEquals(2L, entity.revision)
    }

    @Test
    fun mapperRejectsMalformedThreadFieldsAndForeignRoom() {
        rejected { dto().copy(roomId = otherRoom).toEntity(room) }
        rejected { dto().copy(threadRootId = "not-a-uuid").toEntity(room) }
        rejected { dto().copy(replyCount = -1).toEntity(room) }
        rejected { dto().copy(lastReplySequence = 0).toEntity(room) }
        rejected { dto().copy(lastReplyAt = "yesterday").toEntity(room) }
        rejected { dto().copy(deletedAt = "yesterday").toEntity(room) }
        rejected { dto().copy(revision = -1).toEntity(room) }
    }

    @Test
    fun migration11To12PreservesEditedRowAndOutboxDraftAndDefaultsThreadFields() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val server = "https://chat.example.org"
        val user = "00000000-0000-4000-8000-0000000000aa"
        val name = ChatDatabases.fileName(server, user)
        val schema = JSONObject(File("schemas/${ChatDatabase::class.java.name}/11.json").readText()).getJSONObject("database")
        val legacy = SQLiteDatabase.openOrCreateDatabase(context.getDatabasePath(name), null)
        val entities = schema.getJSONArray("entities")
        for (index in 0 until entities.length()) {
            val entity = entities.getJSONObject(index)
            val table = entity.getString("tableName")
            legacy.execSQL(entity.getString("createSql").replace("`\${TABLE_NAME}`", "`$table`"))
            val indices = entity.optJSONArray("indices") ?: continue
            for (position in 0 until indices.length()) {
                legacy.execSQL(indices.getJSONObject(position).getString("createSql").replace("`\${TABLE_NAME}`", "`$table`"))
            }
        }
        legacy.execSQL("CREATE TABLE room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT)")
        legacy.execSQL("INSERT INTO room_master_table (id, identity_hash) VALUES (42, ?)", arrayOf(schema.getString("identityHash")))
        legacy.execSQL("INSERT INTO rooms (room_id, kind, is_private, created_at, activity) VALUES ('legacy-room', 'channel', 0, 0, 0)")
        legacy.execSQL(
            "INSERT INTO messages (room_id, sequence, message_id, sender_id, client_message_id, text, attachments, " +
                "created_at, reactions, reactions_version, revision, edited_at, deleted_at) " +
                "VALUES ('legacy-room', 1, 'm-1', 's-1', 'c-1', 'kept edited', 'f-1', 1000, 'heart:2:1', 4, 2, 2000, NULL)",
        )
        legacy.execSQL(
            "INSERT INTO outbox (client_message_id, room_id, sender_id, position, text, created_at, state, sequence, error, after_sequence) " +
                "VALUES ('draft-1', 'legacy-room', 's-1', 1, 'draft text', 3000, 'queued', NULL, NULL, 1)",
        )
        legacy.execSQL(
            "INSERT INTO outgoing_files (client_message_id, position, name, type, size, staged, file_id, maybe_stored, timeouts) " +
                "VALUES ('draft-1', 0, 'note.txt', 'text/plain', 4, 'staged-note', NULL, 0, 0)",
        )
        legacy.version = 11
        legacy.close()

        val database = ChatDatabases(context).open(server, user)
        try {
            database.openHelper.readableDatabase.query(
                "SELECT text, attachments, reactions, reactions_version, revision, edited_at, deleted_at, " +
                    "thread_root_id, reply_count, last_reply_sequence, last_reply_at FROM messages WHERE message_id = 'm-1'",
            ).use {
                assertEquals(1, it.count)
                it.moveToFirst()
                assertEquals("kept edited", it.getString(0))
                assertEquals("f-1", it.getString(1))
                assertEquals("heart:2:1", it.getString(2))
                assertEquals(4L, it.getLong(3))
                assertEquals(2L, it.getLong(4))
                assertEquals(2000L, it.getLong(5))
                assertTrue(it.isNull(6))
                assertTrue(it.isNull(7))
                assertEquals(0L, it.getLong(8))
                assertTrue(it.isNull(9))
                assertTrue(it.isNull(10))
            }
            database.openHelper.readableDatabase.query(
                "SELECT room_id, text, state, sequence, error, after_sequence FROM outbox WHERE client_message_id = 'draft-1'",
            ).use {
                assertEquals(1, it.count)
                it.moveToFirst()
                assertEquals("legacy-room", it.getString(0))
                assertEquals("draft text", it.getString(1))
                assertEquals("queued", it.getString(2))
                assertTrue(it.isNull(3))
                assertTrue(it.isNull(4))
                assertEquals(1L, it.getLong(5))
            }
            database.openHelper.readableDatabase.query(
                "SELECT name, staged, file_id FROM outgoing_files WHERE client_message_id = 'draft-1' AND position = 0",
            ).use {
                assertEquals(1, it.count)
                it.moveToFirst()
                assertEquals("note.txt", it.getString(0))
                assertEquals("staged-note", it.getString(1))
                assertTrue(it.isNull(2))
            }
        } finally {
            database.close()
            context.deleteDatabase(name)
        }
    }

    private fun room(id: String) = RoomEntity(
        roomId = id,
        kind = RoomEntity.CHANNEL,
        name = id,
        ownerId = null,
        isPrivate = false,
        createdAt = 0,
        peerId = null,
        lastMessageAt = null,
        activity = 0,
    )

    private fun message(
        roomId: String,
        sequence: Long,
        messageId: String = "$roomId-$sequence",
        threadRootId: String? = null,
        replyCount: Long = 0,
        lastReplySequence: Long? = null,
        lastReplyAt: Long? = null,
        deletedAt: Long? = null,
        revision: Long = 0,
        editedAt: Long? = null,
        text: String = "text $sequence",
        attachments: String = "",
        reactions: String = "",
        reactionsVersion: Long = 0,
    ) = MessageEntity(
        roomId = roomId,
        sequence = sequence,
        messageId = messageId,
        senderId = peer,
        clientMessageId = "c-$roomId-$sequence",
        text = text,
        attachments = attachments,
        createdAt = sequence * 1000,
        reactions = reactions,
        reactionsVersion = reactionsVersion,
        revision = revision,
        editedAt = editedAt,
        deletedAt = deletedAt,
        threadRootId = threadRootId,
        replyCount = replyCount,
        lastReplySequence = lastReplySequence,
        lastReplyAt = lastReplyAt,
    )

    @Test
    fun threadReadsAreScopedOrderedBoundedAndWatched() = runBlocking {
        val database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        val dao: ChatDao = database.dao()
        try {
            dao.storeRoomList(listOf(room(room), room(otherRoom)), complete = true)
            dao.applyLatest(
                room,
                listOf(
                    message(room, 4, threadRootId = rootId),
                    message(room, 3, threadRootId = rootId),
                    message(room, 2, threadRootId = rootId),
                    message(room, 1, messageId = rootId, replyCount = 3, lastReplySequence = 4, lastReplyAt = 4000, revision = 1),
                ),
            )
            dao.applyLatest(
                otherRoom,
                listOf(
                    message(otherRoom, 2, threadRootId = rootId),
                    message(otherRoom, 1, messageId = "other-$rootId"),
                ),
            )

            assertEquals(rootId, dao.threadRoot(room, rootId)?.messageId)
            assertNull(dao.threadRoot(otherRoom, rootId))
            assertEquals(rootId, dao.threadRootFlow(room, rootId).first()?.messageId)
            assertEquals(listOf(2L, 3L, 4L), dao.threadReplies(room, rootId).map { it.sequence })
            assertEquals(listOf(2L, 3L), dao.threadReplies(room, rootId, 2).map { it.sequence })
            assertEquals(listOf(2L, 3L, 4L), dao.threadRepliesFlow(room, rootId).first().map { it.sequence })
            assertEquals(listOf(2L, 3L), dao.threadRepliesFlow(room, rootId, 2).first().map { it.sequence })
            assertEquals(listOf(2L), dao.threadReplies(otherRoom, rootId).map { it.sequence })
            // Replies stay ordinary messages of the room's stored block.
            assertEquals(listOf(1L, 2L, 3L, 4L), dao.storedMessages(room).map { it.sequence })
        } finally {
            database.close()
        }
    }

    @Test
    fun threadMetadataMergeIsMonotonicAcrossReplacement() = runBlocking {
        val database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        val dao: ChatDao = database.dao()
        try {
            dao.storeRoomList(listOf(room(room)), complete = true)
            dao.applyLatest(
                room,
                listOf(
                    message(
                        room,
                        1,
                        messageId = rootId,
                        replyCount = 5,
                        lastReplySequence = 9,
                        lastReplyAt = 9000,
                        deletedAt = 7000,
                        revision = 7,
                        editedAt = 6500,
                        text = "",
                        attachments = "",
                    ),
                ),
            )
            dao.applyLatest(
                room,
                listOf(
                    message(
                        room,
                        1,
                        messageId = rootId,
                        replyCount = 2,
                        lastReplySequence = 5,
                        lastReplyAt = 5000,
                        deletedAt = null,
                        revision = 3,
                        editedAt = 6000,
                        text = "stale",
                        attachments = "stale attachments",
                    ),
                ),
            )
            var stored = dao.threadRoot(room, rootId)!!
            assertEquals(5L, stored.replyCount)
            assertEquals(9L, stored.lastReplySequence)
            assertEquals(9000L, stored.lastReplyAt)
            assertEquals(7000L, stored.deletedAt)
            assertEquals(7L, stored.revision)
            assertEquals(6500L, stored.editedAt)
            assertEquals("", stored.text)
            assertEquals("", stored.attachments)
            assertEquals("", stored.reactions)

            dao.applyLatest(
                room,
                listOf(
                    message(
                        room,
                        1,
                        messageId = rootId,
                        replyCount = 6,
                        lastReplySequence = 11,
                        lastReplyAt = 11000,
                        deletedAt = null,
                        revision = 8,
                        editedAt = 9000,
                        text = "latest",
                        attachments = "latest attachments",
                        reactions = "fire:1:1",
                        reactionsVersion = 5,
                    ),
                ),
            )
            stored = dao.threadRoot(room, rootId)!!
            assertEquals(6L, stored.replyCount)
            assertEquals(11L, stored.lastReplySequence)
            assertEquals(11000L, stored.lastReplyAt)
            assertEquals(7000L, stored.deletedAt)
            assertEquals(7L, stored.revision)
            assertEquals(6500L, stored.editedAt)
            assertEquals("", stored.text)
            assertEquals("", stored.attachments)
            assertEquals("", stored.reactions)
        } finally {
            database.close()
        }
    }

    @Test
    fun threadRootAndReplyEditsRetainRevisionAndEditedAt() = runBlocking {
        val database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        val dao: ChatDao = database.dao()
        try {
            dao.storeRoomList(listOf(room(room)), complete = true)
            dao.applyLatest(
                room,
                listOf(
                    message(room, 2, threadRootId = rootId),
                    message(room, 1, messageId = rootId, replyCount = 1, lastReplySequence = 2, lastReplyAt = 2000),
                ),
            )
            dao.applyLatest(
                room,
                listOf(
                    message(
                        room,
                        2,
                        threadRootId = rootId,
                        revision = 2,
                        editedAt = 6200,
                        text = "edited reply",
                        attachments = "reply-file",
                    ),
                    message(
                        room,
                        1,
                        messageId = rootId,
                        replyCount = 2,
                        lastReplySequence = 3,
                        lastReplyAt = 3000,
                        revision = 1,
                        editedAt = 5100,
                        text = "edited root",
                        attachments = "root-file",
                    ),
                ),
            )
            var root = dao.threadRoot(room, rootId)!!
            var reply = dao.threadRoot(room, "$room-2")!!
            assertEquals("edited root", root.text)
            assertEquals("root-file", root.attachments)
            assertEquals(1L, root.revision)
            assertEquals(5100L, root.editedAt)
            assertEquals(2L, root.replyCount)
            assertEquals("edited reply", reply.text)
            assertEquals("reply-file", reply.attachments)
            assertEquals(2L, reply.revision)
            assertEquals(6200L, reply.editedAt)
            assertEquals(rootId, reply.threadRootId)

            assertTrue(
                dao.applyContext(
                    room,
                    1,
                    listOf(
                        message(room, 1, messageId = rootId, text = "stale root"),
                        message(room, 2, threadRootId = rootId, text = "stale reply"),
                    ),
                ),
            )
            root = dao.threadRoot(room, rootId)!!
            reply = dao.threadRoot(room, "$room-2")!!
            assertEquals("edited root", root.text)
            assertEquals("root-file", root.attachments)
            assertEquals(1L, root.revision)
            assertEquals(5100L, root.editedAt)
            assertEquals(2L, root.replyCount)
            assertEquals("edited reply", reply.text)
            assertEquals("reply-file", reply.attachments)
            assertEquals(2L, reply.revision)
            assertEquals(6200L, reply.editedAt)
            assertEquals(rootId, reply.threadRootId)

            dao.applyFollowing(
                room,
                listOf(
                    message(
                        room,
                        1,
                        messageId = rootId,
                        replyCount = 3,
                        lastReplySequence = 4,
                        lastReplyAt = 4000,
                        revision = 3,
                        editedAt = 7100,
                        text = "newer root",
                    ),
                    message(
                        room,
                        2,
                        threadRootId = rootId,
                        revision = 4,
                        editedAt = 7200,
                        text = "newer reply",
                    ),
                ),
                live = false,
            )
            root = dao.threadRoot(room, rootId)!!
            reply = dao.threadRoot(room, "$room-2")!!
            assertEquals("newer root", root.text)
            assertEquals(3L, root.revision)
            assertEquals(7100L, root.editedAt)
            assertEquals(3L, root.replyCount)
            assertEquals("newer reply", reply.text)
            assertEquals(4L, reply.revision)
            assertEquals(7200L, reply.editedAt)
            assertEquals(rootId, reply.threadRootId)
        } finally {
            database.close()
        }
    }

    @Test
    fun replacementKeepsDeletedRootTombstoneAndClearsReactions() = runBlocking {
        val database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        val dao: ChatDao = database.dao()
        try {
            dao.storeRoomList(listOf(room(room)), complete = true)
            dao.applyLatest(
                room,
                listOf(
                    message(room, 2, threadRootId = rootId),
                    message(
                        room,
                        1,
                        messageId = rootId,
                        replyCount = 1,
                        lastReplySequence = 2,
                        lastReplyAt = 2000,
                        reactions = "heart:2:1",
                        reactionsVersion = 4,
                    ),
                ),
            )
            assertTrue(
                dao.applyMessageUpdate(
                    message(
                        room,
                        1,
                        messageId = rootId,
                        replyCount = 1,
                        lastReplySequence = 2,
                        lastReplyAt = 2000,
                        deletedAt = 7000,
                        revision = 2,
                        editedAt = 6000,
                        text = "",
                        attachments = "",
                    ),
                ),
            )
            assertTrue(
                dao.applyContext(
                    room,
                    1,
                    listOf(
                        message(
                            room,
                            1,
                            messageId = rootId,
                            replyCount = 5,
                            lastReplySequence = 9,
                            lastReplyAt = 9000,
                            revision = 9,
                            editedAt = 9000,
                            text = "revived",
                            attachments = "file-x",
                            reactions = "fire:1:1",
                            reactionsVersion = 8,
                        ),
                        message(room, 2, threadRootId = rootId),
                    ),
                ),
            )
            val root = dao.threadRoot(room, rootId)!!
            assertEquals(5L, root.replyCount)
            assertEquals(9L, root.lastReplySequence)
            assertEquals(9000L, root.lastReplyAt)
            assertEquals(7000L, root.deletedAt)
            assertEquals(2L, root.revision)
            assertEquals(6000L, root.editedAt)
            assertEquals("", root.text)
            assertEquals("", root.attachments)
            assertEquals("", root.reactions)
        } finally {
            database.close()
        }
    }

    @Test
    fun visibleReplyCountProjectionCountsNewerLocalRepliesOncePerRoom() = runBlocking {
        val database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        val dao: ChatDao = database.dao()
        try {
            dao.storeRoomList(listOf(room(room), room(otherRoom)), complete = true)
            dao.applyLatest(
                room,
                listOf(
                    message(room, 4, threadRootId = rootId),
                    message(room, 3, threadRootId = rootId),
                    message(room, 2, threadRootId = rootId),
                    message(room, 1, messageId = rootId, replyCount = 1, lastReplySequence = 2, lastReplyAt = 2000),
                ),
            )
            dao.applyLatest(
                otherRoom,
                listOf(
                    message(otherRoom, 2, threadRootId = rootId),
                    message(otherRoom, 1, messageId = "other-$rootId", replyCount = 4, lastReplySequence = 1),
                ),
            )
            assertEquals(listOf(2L), dao.threadReplies(otherRoom, rootId).map { it.sequence })
            val refresh = PagingSource.LoadParams.Refresh<Int>(key = null, loadSize = 50, placeholdersEnabled = false)

            val before = dao.messages(room).load(refresh) as PagingSource.LoadResult.Page<Int, MessageItem>
            assertEquals(3L, before.data.first { it.message.messageId == rootId }.visibleReplyCount)

            dao.applyLatest(
                room,
                listOf(
                    message(room, 4, threadRootId = rootId),
                    message(room, 3, threadRootId = rootId),
                    message(room, 2, threadRootId = rootId),
                    message(room, 1, messageId = rootId, replyCount = 3, lastReplySequence = 4, lastReplyAt = 4000),
                ),
            )
            assertEquals(3L, dao.threadRoot(room, rootId)!!.replyCount)
            val after = dao.messages(room).load(refresh) as PagingSource.LoadResult.Page<Int, MessageItem>
            assertEquals(3L, after.data.first { it.message.messageId == rootId }.visibleReplyCount)
        } finally {
            database.close()
        }
    }
}
