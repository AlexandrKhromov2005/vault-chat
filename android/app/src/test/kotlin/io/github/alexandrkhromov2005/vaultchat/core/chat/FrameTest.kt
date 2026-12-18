package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.net.ReactionCountDto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FrameTest {
    private val room = "00000000-0000-4000-8000-000000000001"
    private val user = "00000000-0000-4000-8000-0000000000aa"

    @Test
    fun readyAndMembershipFramesAreParsed() {
        assertEquals(
            Frame.Ready(user, "2026-10-15T12:15:00Z"),
            Frame.parse("""{"type":"ready","user_id":"$user","expires_at":"2026-10-15T12:15:00Z"}"""),
        )
        assertEquals(Frame.MemberAdded(room, user), Frame.parse("""{"type":"member.added","room_id":"$room","user_id":"$user"}"""))
        assertEquals(Frame.MemberGone(room, user), Frame.parse("""{"type":"member.left","room_id":"$room","user_id":"$user"}"""))
        assertEquals(Frame.MemberGone(room, user), Frame.parse("""{"type":"member.removed","room_id":"$room","user_id":"$user"}"""))
    }

    @Test
    fun aMessageFrameCarriesTheRestMessage() {
        val frame = Frame.parse(
            """{"type":"message.created","room_id":"$room","future":1,"message":{"message_id":"$user","room_id":"$room",""" +
                """"sender_id":"$user","client_message_id":"$user","text":"hi","sequence":7,"created_at":"2026-10-15T12:00:00Z"}}""",
        )

        assertTrue(frame is Frame.MessageCreated)
        assertEquals(7L, (frame as Frame.MessageCreated).message.sequence)
    }

    private val message = "00000000-0000-4000-8000-000000000002"

    private fun reactionFrame(fields: String) =
        """{"type":"reaction.updated","room_id":"$room","message_id":"$message","user_id":"$user",""" +
            """"reaction":"heart","reacted":true,"reactions_version":5,"reactions":[{"reaction":"heart","count":2}]$fields}"""

    @Test
    fun aReactionFrameCarriesTheAggregateAndItsVersion() {
        assertEquals(
            Frame.ReactionUpdated(room, message, user, "heart", reacted = true, version = 5, reactions = listOf(ReactionCountDto("heart", 2))),
            Frame.parse(reactionFrame(",\"future\":1")),
        )
        val removed = Frame.parse(
            """{"type":"reaction.updated","room_id":"$room","message_id":"$message","user_id":"$user",""" +
                """"reaction":"heart","reacted":false,"reactions_version":6,"reactions":[]}""",
        )
        assertEquals(Frame.ReactionUpdated(room, message, user, "heart", reacted = false, version = 6, reactions = emptyList()), removed)
    }

    @Test
    fun anIncompleteReactionFrameIsIgnored() {
        val complete = reactionFrame("")
        for (broken in listOf(
            complete.replace("\"message_id\":\"$message\"", "\"message_id\":\"not-a-message\""),
            complete.replace("\"user_id\":\"$user\",", ""),
            // The first: the aggregate names the reaction too.
            complete.replaceFirst("\"reaction\":\"heart\",", ""),
            complete.replace("\"reacted\":true", "\"reacted\":\"yes\""),
            complete.replace("\"reactions_version\":5", "\"reactions_version\":0"),
            complete.replace("\"reactions_version\":5", "\"reactions_version\":\"5\""),
            complete.replace("[{\"reaction\":\"heart\",\"count\":2}]", "{}"),
            complete.replace("[{\"reaction\":\"heart\",\"count\":2}]", "[{\"reaction\":\"heart\"}]"),
        )) {
            assertNull(broken, Frame.parse(broken))
        }
    }

    @Test
    fun unknownIncompleteAndMalformedFramesAreIgnored() {
        assertNull(Frame.parse("""{"type":"room.renamed","room_id":"$room"}"""))
        assertNull(Frame.parse("""{"type":"member.added","room_id":"$room"}"""))
        assertNull(Frame.parse("""{"type":"member.added","room_id":"not-a-room","user_id":"$user"}"""))
        assertNull(Frame.parse("""{"type":"message.created","room_id":"$room","message":{"text":"hi"}}"""))
        assertNull(Frame.parse("""{"type":7}"""))
        assertNull(Frame.parse("""["ready"]"""))
        assertNull(Frame.parse("""{"type":"ready""""))
        assertNull(Frame.parse(""))
    }
}
