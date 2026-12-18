package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageDto
import io.github.alexandrkhromov2005.vaultchat.core.net.MessagePage
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class MessageSearchPageTest {
    private val room = "00000000-0000-4000-8000-000000000001"
    private val peer = "00000000-0000-4000-8000-0000000000bb"

    private fun dto(sequence: Long, text: String = "text $sequence") = MessageDto(
        messageId = "00000000-0000-4000-8000-%012d".format(sequence),
        roomId = room,
        senderId = peer,
        clientMessageId = "00000000-0000-4000-9000-%012d".format(sequence),
        text = text,
        sequence = sequence,
        createdAt = "2026-10-27T12:00:00Z",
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
    fun aNewestFirstSearchPageIsAccepted() {
        val page = searchPage(room, cursor = "", limit = 20, page = MessagePage(listOf(dto(9), dto(4)), nextCursor = "4"))
        assertEquals(listOf(9L, 4L), page.messages.map { it.sequence })
        assertEquals("4", page.nextCursor)

        val older = searchPage(room, cursor = "4", limit = 20, page = MessagePage(listOf(dto(2)), nextCursor = ""))
        assertEquals(listOf(2L), older.messages.map { it.sequence })

        val lookahead = searchPage(room, cursor = "", limit = 1, page = MessagePage(listOf(dto(9)), nextCursor = "9"))
        assertEquals("9", lookahead.nextCursor)
    }

    @Test
    fun malformedSearchPagesAreRejected() {
        rejected { searchPage(room, cursor = "", limit = 1, page = MessagePage(listOf(dto(9), dto(4)), "")) }
        rejected { searchPage(room, cursor = "", limit = 20, page = MessagePage(listOf(dto(1), dto(4)), "")) }
        rejected { searchPage(room, cursor = "", limit = 20, page = MessagePage(listOf(dto(4), dto(4)), "")) }
        rejected { searchPage(room, cursor = "4", limit = 20, page = MessagePage(listOf(dto(4)), "")) }
        rejected { searchPage(room, cursor = "04", limit = 20, page = MessagePage(listOf(dto(2)), "")) }
        rejected { searchPage(room, cursor = "", limit = 20, page = MessagePage(listOf(dto(9), dto(4)), nextCursor = "9")) }
        rejected { searchPage(room, cursor = "", limit = 20, page = MessagePage(listOf(), nextCursor = "9")) }
        rejected { searchPage(room, cursor = "", limit = 20, page = MessagePage(listOf(dto(9)), nextCursor = "09")) }
    }
}
