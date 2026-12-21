package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.net.ReactionCountDto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ReactionsTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val bob = "00000000-0000-4000-8000-0000000000bb"

    private fun event(
        version: Long,
        reactions: List<ReactionCountDto>,
        user: String = bob,
        reaction: String = "heart",
        reacted: Boolean = true,
    ) = Frame.ReactionUpdated(
        roomId = "00000000-0000-4000-8000-000000000001",
        messageId = "00000000-0000-4000-8000-000000000002",
        userId = user,
        reaction = reaction,
        reacted = reacted,
        version = version,
        reactions = reactions,
    )

    @Test
    fun theSetIsTheEightKeysOfTheAdrInDisplayOrder() {
        assertEquals(listOf("thumbs_up", "thumbs_down", "heart", "laugh", "surprised", "sad", "fire", "party"), Reactions.KEYS)
    }

    @Test
    fun onlyKnownReactionsWithAPositiveCountAreKeptInTheOrderOfTheSet() {
        val known = Reactions.known(
            listOf(
                ReactionCountDto("party", 1),
                ReactionCountDto("rocket", 4), // a key of a newer server
                ReactionCountDto("heart", 0),
                ReactionCountDto("thumbs_up", 2, me = true),
                ReactionCountDto("fire", -1),
                ReactionCountDto("party", 3), // a repeated key keeps the first
            ),
        )

        assertEquals(listOf(Reaction("thumbs_up", 2, mine = true), Reaction("party", 1, mine = false)), known)
        assertEquals(emptyList<Reaction>(), Reactions.known(null))
    }

    @Test
    fun theStoredFormReadsBackAsWritten() {
        val reactions = listOf(Reaction("thumbs_up", 12, mine = true), Reaction("sad", 1, mine = false))

        val stored = Reactions.encode(reactions)

        assertEquals("thumbs_up:12:1,sad:1:0", stored)
        assertEquals(reactions, Reactions.decode(stored))
        assertEquals("", Reactions.encode(emptyList()))
        assertEquals(emptyList<Reaction>(), Reactions.decode(""))
    }

    @Test
    fun aDamagedStoredFormLosesOnlyItsDamagedParts() {
        val decoded = Reactions.decode("heart:2:1,rocket:1:0,fire:x:0,laugh:0:0,sad:3,party:1:1:9,,surprised:4:0")

        assertEquals(listOf(Reaction("heart", 2, mine = true), Reaction("surprised", 4, mine = false)), decoded)
    }

    @Test
    fun anEventOfAnotherUserKeepsTheUsersOwnReactions() {
        val stored = ReactionState(listOf(Reaction("heart", 1, mine = true), Reaction("fire", 1, mine = false)), version = 2)

        val next = Reactions.afterEvent(stored, event(3, listOf(ReactionCountDto("heart", 2), ReactionCountDto("fire", 1))), me)

        assertEquals(ReactionState(listOf(Reaction("heart", 2, mine = true), Reaction("fire", 1, mine = false)), 3), next)
    }

    @Test
    fun anEventOfTheUsersOtherDeviceSetsOrClearsThatReaction() {
        val stored = ReactionState(listOf(Reaction("heart", 1, mine = false)), version = 2)

        val put = Reactions.afterEvent(stored, event(3, listOf(ReactionCountDto("heart", 2)), user = me), me)!!
        assertEquals(listOf(Reaction("heart", 2, mine = true)), put.reactions)

        val removed = Reactions.afterEvent(put, event(4, listOf(ReactionCountDto("heart", 1)), user = me, reacted = false), me)!!
        assertEquals(listOf(Reaction("heart", 1, mine = false)), removed.reactions)
    }

    @Test
    fun aReactionNobodyHasAnyMoreIsNotTheUsers() {
        val stored = ReactionState(listOf(Reaction("party", 1, mine = true)), version = 5)

        val next = Reactions.afterEvent(stored, event(7, listOf(ReactionCountDto("fire", 1)), reaction = "fire"), me)!!

        assertEquals(listOf(Reaction("fire", 1, mine = false)), next.reactions)
    }

    @Test
    fun anOlderOrRepeatedEventIsDropped() {
        val stored = ReactionState(listOf(Reaction("heart", 3, mine = false)), version = 5)

        assertNull(Reactions.afterEvent(stored, event(5, emptyList()), me))
        assertNull(Reactions.afterEvent(stored, event(4, emptyList()), me))
    }

    @Test
    fun anEventSkipsKeysThisClientDoesNotKnow() {
        val next = Reactions.afterEvent(
            ReactionState(emptyList(), 0),
            event(1, listOf(ReactionCountDto("rocket", 1), ReactionCountDto("laugh", 1)), reaction = "rocket"),
            me,
        )!!

        assertEquals(listOf(Reaction("laugh", 1, mine = false)), next.reactions)
        assertEquals(1L, next.version)
    }
}
