package io.github.alexandrkhromov2005.vaultchat.core.chat.db

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.Frame
import io.github.alexandrkhromov2005.vaultchat.core.net.ReactionCountDto
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner

/**
 * Edits and deletions change a stored message without a new sequence, and
 * copies of it arrive in any order (ADR 0016): the stored content only ever
 * moves to a newer revision, and a tombstone stays one.
 */
@RunWith(SharedNativeRobolectricTestRunner::class)
class EditDaoTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val peer = "00000000-0000-4000-8000-0000000000bb"
    private val roomId = "room-1"
    private lateinit var database: ChatDatabase
    private lateinit var dao: ChatDao

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        dao = database.dao()
        runBlocking { dao.addRoom(RoomEntity(roomId, RoomEntity.CHANNEL, "room", null, false, 0, null, null, 0)) }
    }

    @After
    fun tearDown() {
        database.close()
    }

    private fun message(
        sequence: Long,
        text: String = "text $sequence",
        revision: Long = 0,
        editedAt: Long? = null,
        deletedAt: Long? = null,
        reactions: String = "",
        version: Long = 0,
        sender: String = peer,
        key: String = "c-$sequence",
        attachments: String = "",
    ) = MessageEntity(
        roomId = roomId,
        sequence = sequence,
        messageId = "m-$sequence",
        senderId = sender,
        clientMessageId = key,
        text = text,
        attachments = attachments,
        createdAt = sequence * 1000,
        reactions = reactions,
        reactionsVersion = version,
        revision = revision,
        editedAt = editedAt,
        deletedAt = deletedAt,
    )

    private suspend fun stored(sequence: Long) = dao.storedMessages(roomId).single { it.sequence == sequence }

    private suspend fun loadOneToThree(second: MessageEntity = message(2)) {
        dao.applyLatest(roomId, listOf(message(3), second, message(1)))
    }

    @Test
    fun pagesWithANewerRevisionReplaceTheStoredText() = runBlocking {
        loadOneToThree()

        // Nothing new to append, but message 2 was edited meanwhile.
        dao.applyLatest(roomId, listOf(message(3), message(2, "fixed", revision = 1, editedAt = 5000), message(1)))
        assertEquals("fixed", stored(2).text)
        assertEquals(1L, stored(2).revision)
        assertEquals(5000L, stored(2).editedAt)

        // A catch-up page that repeats it.
        dao.applyFollowing(roomId, listOf(message(2, "again", revision = 2, editedAt = 6000), message(3), message(4)), live = false)
        assertEquals("again", stored(2).text)
        assertEquals(listOf(1L, 2L, 3L, 4L), dao.storedMessages(roomId).map { it.sequence })
    }

    @Test
    fun anOlderOrEqualRevisionNeverUndoesANewerOne() = runBlocking {
        loadOneToThree(message(2, "newest", revision = 3, editedAt = 9000))

        dao.applyLatest(roomId, listOf(message(3), message(2, "older", revision = 2, editedAt = 8000), message(1)))
        dao.applyFollowing(roomId, listOf(message(2, "same revision", revision = 3, editedAt = 9000), message(3)), live = true)
        assertFalse(dao.applyMessageUpdate(message(2, "event", revision = 3, editedAt = 9000)))
        assertFalse(dao.applyChangedMessage(message(2, "answer", revision = 1, editedAt = 7000)))
        assertTrue(dao.applyContext(roomId, 2, listOf(message(2, "context", revision = 2, editedAt = 8000), message(3))))

        assertEquals("newest", stored(2).text)
        assertEquals(3L, stored(2).revision)
        assertEquals(9000L, stored(2).editedAt)
    }

    @Test
    fun anUpdateEventChangesTheTextAndKeepsTheReactions() = runBlocking {
        loadOneToThree(message(2, reactions = "heart:1:1", version = 2))

        assertTrue(dao.applyMessageUpdate(message(2, "fixed", revision = 1, editedAt = 7000)))
        assertFalse(dao.applyMessageUpdate(message(9, "not stored", revision = 1, editedAt = 7000)))

        val edited = stored(2)
        assertEquals("fixed", edited.text)
        assertEquals(7000L, edited.editedAt)
        assertEquals("heart:1:1", edited.reactions)
        assertEquals(2L, edited.reactionsVersion)
    }

    @Test
    fun anAnswerStoresTheNewerRevisionWithItsReactions() = runBlocking {
        loadOneToThree(message(2, reactions = "heart:1:0", version = 1))

        assertTrue(dao.applyChangedMessage(message(2, "fixed", revision = 1, editedAt = 7000, reactions = "heart:2:1", version = 2)))

        assertEquals("fixed", stored(2).text)
        assertEquals("heart:2:1", stored(2).reactions)
        assertEquals(2L, stored(2).reactionsVersion)
    }

    @Test
    fun aTombstoneDropsTheTextFilesAndReactionsAndNothingBringsThemBack() = runBlocking {
        loadOneToThree(message(2, reactions = "heart:2:1", version = 4, attachments = "f-1"))

        assertTrue(dao.applyMessageUpdate(message(2, "", revision = 1, deletedAt = 8000)))
        // A reaction committed before the deletion may still arrive, and so may
        // its answer, an older page, or a server's later copy.
        val late = Frame.ReactionUpdated(roomId, "m-2", peer, "fire", reacted = true, version = 5, reactions = listOf(ReactionCountDto("fire", 1)))
        assertFalse(dao.applyReactionEvent(late, me))
        assertFalse(dao.applyReactions(roomId, "m-2", "fire:1:1", 6))
        dao.applyLatest(roomId, listOf(message(3), message(2, reactions = "fire:1:0", version = 7), message(1)))
        assertFalse(dao.applyChangedMessage(message(2, "back", revision = 5, editedAt = 9000, reactions = "fire:1:0", version = 8)))

        val tombstone = stored(2)
        assertEquals(8000L, tombstone.deletedAt)
        assertEquals("", tombstone.text)
        assertEquals("", tombstone.attachments)
        assertEquals("", tombstone.reactions)
        assertEquals(1L, tombstone.revision)
    }

    @Test
    fun aBlockThatIsReplacedKeepsNewerRevisionsAndTombstones() = runBlocking {
        loadOneToThree(message(2, "", revision = 2, deletedAt = 9000))
        dao.applyMessageUpdate(message(3, "fixed", revision = 1, editedAt = 9500))

        assertTrue(dao.applyContext(roomId, 2, listOf(message(2, "older", revision = 1, editedAt = 8000, reactions = "heart:1:0", version = 1), message(3))))

        assertEquals(9000L, stored(2).deletedAt)
        assertEquals("", stored(2).text)
        assertEquals("", stored(2).reactions)
        assertEquals("fixed", stored(3).text)
    }

    /**
     * ADR 0016: a repeated send of an edited or deleted message is answered with
     * its current state. A stored message of the user with the queued key and a
     * revision is that message, whatever its text now.
     */
    @Test
    fun anOwnQueuedMessageChangedElsewhereLeavesTheQueue() = runBlocking {
        dao.applyLatest(roomId, listOf(message(1)))
        for ((key, text) in listOf("c-2" to "typo", "c-3" to "regret")) {
            assertTrue(dao.enqueue(OutgoingEntity(key, roomId, me, 0, text, createdAt = 0, state = OutgoingEntity.QUEUED)))
        }

        dao.applyFollowing(
            roomId,
            listOf(
                message(2, "fixed", revision = 1, editedAt = 5000, sender = me, key = "c-2"),
                message(3, "", revision = 1, deletedAt = 6000, sender = me, key = "c-3"),
            ),
            live = true,
        )

        assertEquals(emptyList<OutgoingEntity>(), dao.storedOutgoing(roomId))
    }

    @Test
    fun tombstonesAreNotUnreadAndNotShownInNotifications() = runBlocking {
        dao.applyLatest(roomId, listOf(message(3, "", revision = 1, deletedAt = 9000), message(2), message(1)), readThrough = 0)

        val item = dao.roomList(me).first().single()
        assertEquals(2, item.unread)
        assertTrue(item.lastDeleted)
        assertEquals(listOf("text 1", "text 2"), dao.takeNotices(me, shown = 5).single().messages.map { it.text })
    }
}
