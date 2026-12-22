package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.net.GatewayJson
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageDto
import io.github.alexandrkhromov2005.vaultchat.core.net.ReactionCountDto
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull

/** A frame from the Gateway's WebSocket (docs/chat/realtime.md). */
sealed interface Frame {
    /** The connection is authenticated until [expiresAt] (server time, as sent). */
    data class Ready(val userId: String, val expiresAt: String?) : Frame

    data class MessageCreated(val roomId: String, val message: MessageDto) : Frame

    /**
     * A message was edited or deleted (ADR 0016): [message] as history shows
     * it, without reactions. It applies only with a newer revision.
     */
    data class MessageUpdated(val roomId: String, val message: MessageDto) : Frame

    data class MemberAdded(val roomId: String, val userId: String) : Frame

    /** `member.removed` and `member.left`: the user is no longer a member. */
    data class MemberGone(val roomId: String, val userId: String) : Frame

    /**
     * The reactions of a message changed: [userId] put ([reacted]) or removed
     * [reaction]. [reactions] is the whole aggregate after the change, without
     * `me`, at [version].
     */
    data class ReactionUpdated(
        val roomId: String,
        val messageId: String,
        val userId: String,
        val reaction: String,
        val reacted: Boolean,
        val version: Long,
        val reactions: List<ReactionCountDto>,
    ) : Frame

    /** A call change or signal; the client reconciles it through REST. */
    data class CallEvent(val type: String, val callId: String) : Frame

    companion object {
        /**
         * Parses a text frame. Unknown types, frames without the fields their
         * type needs and malformed JSON give null and are ignored.
         */
        fun parse(text: String): Frame? {
            val frame = try {
                GatewayJson.parseToJsonElement(text).jsonObject
            } catch (e: SerializationException) {
                return null
            } catch (e: IllegalArgumentException) {
                // Not a JSON object.
                return null
            }
            val type = frame.string("type") ?: return null
            if (type == "ready") return frame.string("user_id")?.let { Ready(it, frame.string("expires_at")) }
            if (type.startsWith("call.")) {
                val callId = frame.string("call_id")?.takeIf { it.matches(Regex("[0-9A-F]{64}")) } ?: return null
                return CallEvent(type, callId)
            }
            val roomId = frame.string("room_id")?.takeIf(::isUuid) ?: return null
            return when (type) {
                "message.created" -> message(frame)?.let { MessageCreated(roomId, it) }
                "message.updated" -> message(frame)?.let { MessageUpdated(roomId, it) }
                "member.added" -> frame.string("user_id")?.let { MemberAdded(roomId, it) }
                "member.removed", "member.left" -> frame.string("user_id")?.let { MemberGone(roomId, it) }
                "reaction.updated" -> reaction(roomId, frame)
                else -> null
            }
        }

        private fun message(frame: JsonObject): MessageDto? = frame["message"]?.let { message ->
            try {
                GatewayJson.decodeFromJsonElement<MessageDto>(message)
            } catch (e: IllegalArgumentException) {
                // SerializationException is an IllegalArgumentException.
                null
            }
        }

        /** A `reaction.updated` frame, or null unless every field the client relies on is there. */
        private fun reaction(roomId: String, frame: JsonObject): ReactionUpdated? {
            val messageId = frame.string("message_id")?.takeIf(::isUuid) ?: return null
            val userId = frame.string("user_id")?.takeIf(::isUuid) ?: return null
            val reaction = frame.string("reaction")?.takeIf { it.isNotEmpty() } ?: return null
            val reacted = (frame["reacted"] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull ?: return null
            val version = (frame["reactions_version"] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull?.takeIf { it > 0 } ?: return null
            val reactions = try {
                GatewayJson.decodeFromJsonElement<List<ReactionCountDto>>(frame["reactions"] ?: return null)
            } catch (e: IllegalArgumentException) {
                return null
            }
            return ReactionUpdated(roomId, messageId, userId, reaction, reacted, version, reactions)
        }

        private fun JsonObject.string(key: String): String? = (get(key) as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
    }
}
