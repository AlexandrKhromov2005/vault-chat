package io.github.alexandrkhromov2005.vaultchat.core.chat.db

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner

@RunWith(SharedNativeRobolectricTestRunner::class)
class ContextDaoTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val peer = "00000000-0000-4000-8000-0000000000bb"
    private lateinit var database: ChatDatabase
    private lateinit var dao: ChatDao

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        dao = database.dao()
    }

    @After
    fun tearDown() {
        database.close()
    }

    private fun room(n: Int) = RoomEntity(
        roomId = "room-$n",
        kind = RoomEntity.CHANNEL,
        name = "room $n",
        ownerId = null,
        isPrivate = false,
        createdAt = 0,
        peerId = null,
        lastMessageAt = null,
        activity = 0,
    )

    private fun message(roomId: String, sequence: Long) = MessageEntity(
        roomId = roomId,
        sequence = sequence,
        messageId = "$roomId-m$sequence",
        senderId = peer,
        clientMessageId = "c-$sequence",
        text = "text $sequence",
        attachments = "",
        createdAt = sequence * 1000,
    )

    private fun newestFirst(roomId: String, range: LongProgression) = range.map { message(roomId, it) }

    private fun queued(roomId: String, cid: String) = OutgoingEntity(
        clientMessageId = cid,
        roomId = roomId,
        senderId = me,
        position = 0,
        text = "queued $cid",
        createdAt = 0,
        state = OutgoingEntity.QUEUED,
    )

    private suspend fun assertContiguous(roomId: String) {
        val block = dao.timeline(roomId)!!
        assertEquals((block.oldest..block.newest).toList(), dao.storedMessages(roomId).map { it.sequence })
    }

    @Test
    fun contextReplacesOnlyThatRoomsBlockAndKeepsOutbox() = runBlocking {
        dao.storeRoomList(listOf(room(1), room(2)), complete = true)
        dao.applyLatest("room-1", newestFirst("room-1", 8L downTo 1L))
        dao.applyLatest("room-2", newestFirst("room-2", 3L downTo 1L))
        dao.markRead("room-1", 8)
        dao.enqueue(queued("room-1", "queued-1"))
        dao.enqueue(queued("room-1", "queued-2"))
        dao.markFailed("queued-2", OutgoingEntity.ERROR_INVALID)

        assertTrue(dao.applyContext("room-1", target = 3, page = (3L..6L).map { message("room-1", it) }))
        assertContiguous("room-1")
        assertEquals(listOf(3L, 4L, 5L, 6L), dao.storedMessages("room-1").map { it.sequence })
        assertEquals(TimelineEntity("room-1", newest = 6, oldest = 3, lastRead = 6), dao.timeline("room-1"))
        assertEquals(listOf(1L, 2L, 3L), dao.storedMessages("room-2").map { it.sequence })
        assertEquals(listOf("queued-1", "queued-2"), dao.storedOutgoing("room-1").map { it.clientMessageId })
        assertFalse(dao.applyContext("room-1", target = 3, page = listOf(message("room-1", 4))))
    }

    @Test
    fun contextKeepsOlderHistoryAndCatchUpContiguous() = runBlocking {
        dao.storeRoomList(listOf(room(1)), complete = true)
        dao.applyLatest("room-1", newestFirst("room-1", 10L downTo 1L))
        dao.markRead("room-1", 10)

        assertTrue(dao.applyContext("room-1", target = 5, page = (5L..7L).map { message("room-1", it) }))
        assertEquals(TimelineEntity("room-1", newest = 7, oldest = 5, lastRead = 7), dao.timeline("room-1"))
        assertTrue(dao.timeline("room-1")!!.hasOlder)

        // A gap starts catch-up; the next message extends the block after the context.
        assertEquals(ChatDao.Following.GAP, dao.applyFollowing("room-1", listOf(message("room-1", 9)), live = true))
        assertEquals(ChatDao.Following.APPLIED, dao.applyFollowing("room-1", listOf(message("room-1", 8)), live = true))
        assertContiguous("room-1")

        // Older history before the context target extends at cursor = target.
        assertTrue(dao.applyOlder("room-1", newestFirst("room-1", 4L downTo 3L)))
        assertContiguous("room-1")
        assertTrue(dao.applyOlder("room-1", newestFirst("room-1", 2L downTo 1L)))
        assertContiguous("room-1")
        assertEquals(1L, dao.timeline("room-1")!!.oldest)
    }

    @Test
    fun contextAtOneHasNoOlderHistory() = runBlocking {
        dao.storeRoomList(listOf(room(1)), complete = true)
        dao.applyLatest("room-1", newestFirst("room-1", 8L downTo 1L))

        assertTrue(dao.applyContext("room-1", target = 1, page = (1L..2L).map { message("room-1", it) }))
        val block = dao.timeline("room-1")!!
        assertEquals(1L, block.oldest)
        assertFalse(block.hasOlder)
        assertFalse(dao.applyOlder("room-1", emptyList()))
    }
}
