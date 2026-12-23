package io.github.alexandrkhromov2005.vaultchat.core.chat.db

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.Frame
import io.github.alexandrkhromov2005.vaultchat.core.net.ReactionCountDto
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
 * Reactions change a stored message without a new sequence, and copies of it
 * arrive in any order: the stored reactions only ever move to a newer version.
 */
@RunWith(SharedNativeRobolectricTestRunner::class)
class ReactionDaoTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val peer = "00000000-0000-4000-8000-0000000000bb"
    private val roomId = "room-1"
    private lateinit var database: ChatDatabase
    private lateinit var dao: ChatDao

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        dao = database.dao()
        runBlocking {
            dao.addRoom(RoomEntity(roomId, RoomEntity.CHANNEL, "room", null, false, 0, null, null, 0))
            dao.addRoom(RoomEntity("room-2", RoomEntity.CHANNEL, "other", null, false, 0, null, null, 0))
        }
    }

    @After
    fun tearDown() {
        database.close()
    }

    private fun message(sequence: Long, reactions: String = "", version: Long = 0, room: String = roomId) = MessageEntity(
        roomId = room,
        sequence = sequence,
        messageId = "m-$sequence",
        senderId = peer,
        clientMessageId = "c-$sequence",
        text = "text $sequence",
        attachments = "",
        createdAt = sequence * 1000,
        reactions = reactions,
        reactionsVersion = version,
    )

    private fun event(version: Long, reactions: List<ReactionCountDto>, user: String = peer, reacted: Boolean = true, room: String = roomId) =
        Frame.ReactionUpdated(room, "m-2", user, "heart", reacted, version, reactions)

    private suspend fun stored(sequence: Long) = dao.storedMessages(roomId).single { it.sequence == sequence }

    private suspend fun loadOneToThree(second: MessageEntity = message(2, "heart:1:1", 3)) {
        dao.applyLatest(roomId, listOf(message(3), second, message(1)))
    }

    @Test
    fun aHistoryPageStoresTheReactionsItCarries() = runBlocking {
        loadOneToThree()

        assertEquals("heart:1:1", stored(2).reactions)
        assertEquals(3L, stored(2).reactionsVersion)
        assertEquals("", stored(1).reactions)
    }

    @Test
    fun aLatestPageWithNewerReactionsUpdatesStoredMessages() = runBlocking {
        loadOneToThree()

        // Nothing new to append, but message 2 changed meanwhile.
        dao.applyLatest(roomId, listOf(message(3, "fire:1:0", 1), message(2, "heart:2:1", 4), message(1)))

        assertEquals("heart:2:1", stored(2).reactions)
        assertEquals("fire:1:0", stored(3).reactions)
    }

    @Test
    fun aCatchUpPageThatRepeatsAStoredMessageUpdatesItsReactions() = runBlocking {
        loadOneToThree()

        dao.applyFollowing(roomId, listOf(message(2, "heart:2:1", 4), message(3), message(4)), live = false)

        assertEquals("heart:2:1", stored(2).reactions)
        assertEquals(listOf(1L, 2L, 3L, 4L), dao.storedMessages(roomId).map { it.sequence })
    }

    @Test
    fun anOlderCopyNeverUndoesNewerReactions() = runBlocking {
        loadOneToThree(message(2, "heart:3:0", 9))

        dao.applyLatest(roomId, listOf(message(3), message(2, "heart:1:0", 8), message(1)))
        dao.applyFollowing(roomId, listOf(message(2), message(3)), live = true)

        assertEquals("heart:3:0", stored(2).reactions)
        assertEquals(9L, stored(2).reactionsVersion)
    }

    @Test
    fun aContextPageThatReplacesTheBlockKeepsNewerReactions() = runBlocking {
        loadOneToThree(message(2, "heart:3:0", 9))

        assertTrue(dao.applyContext(roomId, 2, listOf(message(2, "heart:1:0", 8), message(3))))

        assertEquals("heart:3:0", stored(2).reactions)
        assertEquals(9L, stored(2).reactionsVersion)
    }

    @Test
    fun anAnswerReplacesOlderReactionsAndCorrectsTheUsersOwnAtTheSameVersion() = runBlocking {
        loadOneToThree(message(2, "heart:1:0", 3))

        // The same version, but this device missed that the reaction is the user's.
        assertTrue(dao.applyReactions(roomId, "m-2", "heart:1:1", 3))
        assertFalse(dao.applyReactions(roomId, "m-2", "heart:1:1", 3))
        assertFalse(dao.applyReactions(roomId, "m-2", "", 2))
        assertTrue(dao.applyReactions(roomId, "m-2", "", 4))
        assertFalse(dao.applyReactions("room-2", "m-2", "fire:1:1", 9))
        assertFalse(dao.applyReactions(roomId, "m-9", "fire:1:1", 9))

        assertEquals("", stored(2).reactions)
        assertEquals(4L, stored(2).reactionsVersion)
    }

    @Test
    fun anEventChangesTheCountsAndKeepsTheUsersOwn() = runBlocking {
        loadOneToThree()

        assertTrue(dao.applyReactionEvent(event(4, listOf(ReactionCountDto("heart", 2), ReactionCountDto("laugh", 1))), me))

        assertEquals("heart:2:1,laugh:1:0", stored(2).reactions)
        assertEquals(4L, stored(2).reactionsVersion)
    }

    @Test
    fun anOlderEventOrOneForAnotherRoomOrAMessageNotStoredChangesNothing() = runBlocking {
        loadOneToThree()

        assertFalse(dao.applyReactionEvent(event(3, emptyList()), me))
        assertFalse(dao.applyReactionEvent(event(2, emptyList()), me))
        assertFalse(dao.applyReactionEvent(event(9, emptyList(), room = "room-2"), me))
        assertFalse(dao.applyReactionEvent(event(9, emptyList()).copy(messageId = "m-9"), me))

        assertEquals("heart:1:1", stored(2).reactions)
        assertEquals(3L, stored(2).reactionsVersion)
    }
}
