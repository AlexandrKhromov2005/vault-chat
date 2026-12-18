package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.net.ReactionCountDto

/** One reaction of a message: its key, how many members put it, and whether the user did. */
data class Reaction(val key: String, val count: Long, val mine: Boolean)

/** A message's reactions with the version they have (docs/chat/messages.md). */
data class ReactionState(val reactions: List<Reaction>, val version: Long)

/**
 * Reactions to messages (ADR 0015). A message reaches the client from
 * history, from a reaction answer and from `reaction.updated`, in any order;
 * the version decides which copy is current.
 */
object Reactions {
    /** The fixed set, in display order. */
    val KEYS: List<String> = listOf("thumbs_up", "thumbs_down", "heart", "laugh", "surprised", "sad", "fire", "party")

    /** Known reactions with a positive count, in the order of the set; keys of a newer server are skipped. */
    fun known(reactions: List<ReactionCountDto>?): List<Reaction> = emptyList()

    /** The stored form of [reactions]: `key:count:mine` separated by commas. */
    fun encode(reactions: List<Reaction>): String = ""

    /** Reads [encode]'s form; anything else is skipped. */
    fun decode(stored: String): List<Reaction> = emptyList()

    /**
     * [stored] after a `reaction.updated` event for user [me], or null when
     * the event is not newer. The event has no `me`: the user's own
     * reactions stay, except the one it reports for this user (another of
     * their devices), and those whose count is gone.
     */
    fun afterEvent(stored: ReactionState, event: Frame.ReactionUpdated, me: String): ReactionState? = null
}
