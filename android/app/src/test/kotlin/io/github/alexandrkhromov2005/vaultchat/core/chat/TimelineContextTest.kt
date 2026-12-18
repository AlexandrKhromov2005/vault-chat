package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.TimelineEntity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TimelineContextTest {
    private val room = "00000000-0000-4000-8000-000000000001"
    private val other = "00000000-0000-4000-8000-000000000002"

    private fun message(sequence: Long, roomId: String = room) = MessageEntity(
        roomId = roomId,
        sequence = sequence,
        messageId = "m$sequence",
        senderId = "s",
        clientMessageId = "c$sequence",
        text = "text $sequence",
        attachments = "",
        createdAt = sequence * 1000,
    )

    private fun block(oldest: Long, newest: Long, lastRead: Long = newest) =
        TimelineEntity(room, newest, oldest, lastRead)

    @Test
    fun contextReplacesTheBlockFromTargetAndBoundsTheReadPosition() {
        val update = Timeline.context(room, block(oldest = 1, newest = 20, lastRead = 18), target = 5, page = (5L..8L).map(::message))!!

        assertEquals(TimelineEntity(room, newest = 8, oldest = 5, lastRead = 8), update.timeline)
        assertEquals(listOf(5L, 6L, 7L, 8L), update.insert.map { it.sequence })
        assertTrue(update.replace)
        assertTrue(update.timeline.hasOlder)

        val preserved = Timeline.context(room, block(oldest = 1, newest = 20, lastRead = 3), target = 5, page = listOf(message(5)))!!
        assertEquals(3L, preserved.timeline.lastRead)
    }

    @Test
    fun contextAtOneHasNoOlderHistory() {
        val update = Timeline.context(room, block(oldest = 10, newest = 20), target = 1, page = (1L..3L).map(::message))!!

        assertEquals(1L, update.timeline.oldest)
        assertFalse(update.timeline.hasOlder)
        assertEquals(3L, update.timeline.newest)
    }

    @Test
    fun contextRejectsEmptyOrNoncontiguousOrForeignPages() {
        val current = block(oldest = 1, newest = 20)
        assertNull(Timeline.context(room, current, target = 5, page = emptyList()))
        assertNull(Timeline.context(room, current, target = 5, page = listOf(message(6))))
        assertNull(Timeline.context(room, current, target = 5, page = listOf(message(5), message(7))))
        assertNull(Timeline.context(room, current, target = 5, page = listOf(message(5), message(6, other))))
        assertNull(Timeline.context(room, current, target = 0, page = listOf(message(1))))
    }
}
