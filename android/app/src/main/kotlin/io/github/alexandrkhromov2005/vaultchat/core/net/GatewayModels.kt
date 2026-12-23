package io.github.alexandrkhromov2005.vaultchat.core.net

import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonTransformingSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

// Request and response bodies of docs/api/gateway.yaml. Unknown fields are
// ignored, so the server can add fields without breaking older clients.

@Serializable
data class LoginRequest(val email: String, val password: String)

@Serializable
data class RegisterRequest(
    val email: String,
    val username: String,
    val password: String,
    @SerialName("invitation_token") val invitationToken: String,
)

@Serializable
data class RefreshTokenRequest(@SerialName("refresh_token") val refreshToken: String)

@Serializable
data class TokenPair(
    @SerialName("user_id") val userId: String,
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("access_expires_at") val accessExpiresAt: String,
)

@Serializable
data class User(
    @SerialName("user_id") val userId: String,
    val username: String,
    val email: String? = null,
)

/** A created account; the server may require the email to be confirmed before login. */
@Serializable
data class Registration(
    @SerialName("user_id") val userId: String,
    val username: String,
    val email: String? = null,
    @SerialName("verification_required") val verificationRequired: Boolean = false,
)

@Serializable
data class EmailVerificationRequest(val email: String, val password: String)

/** The same answer whether or not an email is sent. */
@Serializable
data class EmailAcknowledgement(val message: String? = null)

@Serializable
internal data class ErrorEnvelope(val error: ErrorBody? = null)

@Serializable
internal data class ErrorBody(val code: String? = null, val message: String? = null)

/** A room as listed by `GET /api/v1/rooms` or read by `GET /api/v1/rooms/{room_id}`. */
@Serializable
data class RoomDto(
    @SerialName("room_id") val roomId: String,
    val kind: String,
    val name: String? = null,
    @SerialName("owner_id") val ownerId: String? = null,
    val private: Boolean = false,
    @SerialName("created_at") val createdAt: String,
    @SerialName("participant_ids") val participantIds: List<String>? = null,
    @SerialName("encryption_mode") val encryptionMode: String = "plain",
    @SerialName("last_message_at") val lastMessageAt: String? = null,
)

@Serializable
data class RoomPage(val rooms: List<RoomDto>, @SerialName("next_cursor") val nextCursor: String)

@Serializable
data class MessageDto(
    @SerialName("message_id") val messageId: String,
    @SerialName("room_id") val roomId: String,
    @SerialName("sender_id") val senderId: String,
    @SerialName("client_message_id") val clientMessageId: String,
    val text: String,
    @SerialName("attachment_ids") val attachmentIds: List<String>? = null,
    val sequence: Long,
    @SerialName("created_at") val createdAt: String,
    /** Left out while the message never had a reaction (docs/chat/messages.md). */
    val reactions: List<ReactionCountDto>? = null,
    @SerialName("reactions_version") val reactionsVersion: Long = 0,
    /** Grows with every edit and the deletion; left out while 0 (ADR 0016). */
    val revision: Long = 0,
    @SerialName("edited_at") val editedAt: String? = null,
    @SerialName("thread_root_id") val threadRootId: String? = null,
    @SerialName("reply_count") val replyCount: Long = 0,
    @SerialName("last_reply_sequence") val lastReplySequence: Long? = null,
    @SerialName("last_reply_at") val lastReplyAt: String? = null,
    /** Set on a tombstone, which has no text, files or reactions. */
    @SerialName("deleted_at") val deletedAt: String? = null,
)

/** Body of `PATCH /api/v1/rooms/{room_id}/messages/{message_id}`: the new text and the revision it was written from. */
@Serializable
data class EditMessageRequest(val text: String, val revision: Long)

/** One reaction of a message; [me] is the caller's own, and absent from events. */
@Serializable
data class ReactionCountDto(val reaction: String, val count: Long, val me: Boolean = false)

/** The answer of putting or removing a reaction: the message's aggregate. */
@Serializable
data class MessageReactionsDto(
    @SerialName("message_id") val messageId: String,
    val reactions: List<ReactionCountDto> = emptyList(),
    @SerialName("reactions_version") val reactionsVersion: Long = 0,
)

/** [attachmentIds] is left out of a text message, as the server expects. */
@Serializable
data class SendMessageRequest(
    @SerialName("client_message_id") val clientMessageId: String,
    val text: String,
    @SerialName("attachment_ids") val attachmentIds: List<String>? = null,
    @SerialName("thread_root_id") val threadRootId: String? = null,
)

@Serializable
data class MessagePage(val messages: List<MessageDto>, @SerialName("next_cursor") val nextCursor: String)

@Serializable
data class ThreadPage(
    val root: MessageDto,
    val messages: List<MessageDto>,
    @SerialName("next_cursor") val nextCursor: String,
)

/** Body of `POST /api/v1/rooms/{room_id}/messages/search`; [mode] is `prefix` or `phrase`. */
@Serializable
data class MessageSearchRequest(
    val query: String,
    val mode: String,
    val cursor: String = "",
    val limit: Int = 20,
)

@Serializable
data class PublicProfile(@SerialName("user_id") val userId: String, val username: String)

@Serializable
data class UserPage(val users: List<PublicProfile>)

@Serializable
data class OpenDirectRequest(@SerialName("peer_user_id") val peerUserId: String)

@Serializable
data class CreateChannelRequest(val name: String, val private: Boolean)

@Serializable
data class MemberDto(@SerialName("user_id") val userId: String, @SerialName("joined_at") val joinedAt: String)

@Serializable
data class MemberPage(val members: List<MemberDto>, @SerialName("next_cursor") val nextCursor: String)

/** One member's connection state (docs/presence.md); [status] is open for future states. */
@Serializable
data class PresenceDto(
    @SerialName("user_id") val userId: String,
    val status: String,
    @SerialName("last_seen") val lastSeen: String? = null,
)

@Serializable
data class PresencePage(
    val presence: List<PresenceDto>,
    @SerialName("next_cursor") val nextCursor: String,
)

/** A device's push token (docs/push.md). */
@Serializable
data class PushTokenRequest(val provider: String, val token: String)

/** Body of `POST /api/v1/devices/enrollment/challenge` (docs/device-identity.md). */
@Serializable
data class DeviceChallengeRequest(
    @SerialName("device_id") val deviceId: String,
    @SerialName("public_key") val publicKey: String,
)

/** Body of `POST /api/v1/devices/enrollment/complete`. */
@Serializable
data class DeviceEnrollmentCompletionRequest(
    @SerialName("device_id") val deviceId: String,
    @SerialName("public_key") val publicKey: String,
    val challenge: String,
    val signature: String,
)

/** Challenge issuance response; [audience] is fixed to `vault-chat-auth`. */
@Serializable
data class DeviceChallenge(
    val challenge: String,
    @SerialName("expires_at") val expiresAt: String,
    val audience: String,
)

/** One enrolled device identity (`Device` in docs/api/gateway.yaml). */
@Serializable
data class DeviceDto(
    @SerialName("device_id") val deviceId: String,
    @SerialName("public_key") val publicKey: String,
    val algorithm: String,
    @SerialName("enrolled_at") val enrolledAt: String,
    @SerialName("revoked_at") val revokedAt: String? = null,
)

@Serializable
data class DeviceTrustPublishRequest(
    val version: Long,
    @SerialName("list_wire") val listWire: String,
    @SerialName("link_wire") val linkWire: String? = null,
)

private object TrustVersion : JsonTransformingSerializer<Long>(Long.serializer()) {
    override fun transformDeserialize(element: JsonElement): JsonElement {
        if (element !is JsonPrimitive || element.isString || element.content.toLongOrNull()?.let { it > 0 } != true) {
            throw SerializationException("invalid device trust version")
        }
        return element
    }
}

@Serializable
data class DeviceTrustDto(
    @SerialName("user_id") val userId: String,
    @Serializable(with = TrustVersion::class) val version: Long,
    @SerialName("list_wire") val listWire: String,
    @SerialName("link_wire") val linkWire: String? = null,
    @SerialName("updated_at") val updatedAt: String,
)

@Serializable
data class KeyPackagePublishRequest(
    val wire: String,
    @SerialName("trust_version") val trustVersion: String,
    @SerialName("not_before") val notBefore: String,
    @SerialName("not_after") val notAfter: String,
)

@Serializable
data class KeyPackagePublicationDto(
    @SerialName("device_id") val deviceId: String,
    val reference: String,
    @SerialName("wire_digest") val wireDigest: String,
    @SerialName("trust_version") val trustVersion: String,
    @SerialName("not_before") val notBefore: String,
    @SerialName("not_after") val notAfter: String,
    @SerialName("published_at") val publishedAt: String,
)

@Serializable
data class TakeKeyPackageRequest(
    @SerialName("peer_device_id") val peerDeviceId: String,
    @SerialName("peer_trust_version") val peerTrustVersion: String,
)

@Serializable
data class KeyPackageTakeDto(
    @SerialName("room_id") val roomId: String,
    @SerialName("user_id") val userId: String,
    @SerialName("device_id") val deviceId: String,
    val reference: String,
    val wire: String,
    @SerialName("wire_digest") val wireDigest: String,
    @SerialName("trust_version") val trustVersion: String,
    @SerialName("not_before") val notBefore: String,
    @SerialName("not_after") val notAfter: String,
)

/** A file's metadata (`File` in docs/api/gateway.yaml). */
@Serializable
data class FileDto(
    @SerialName("file_id") val fileId: String,
    @SerialName("room_id") val roomId: String,
    @SerialName("owner_id") val ownerId: String,
    val filename: String,
    @SerialName("content_type") val contentType: String,
    val size: Long,
    @SerialName("created_at") val createdAt: String,
)

@Serializable
data class CallCommand(@SerialName("command_id") val commandId: String)

@Serializable
data class CreateCallRequest(
    @SerialName("room_id") val roomId: String,
    @SerialName("command_id") val commandId: String,
)

@Serializable
data class CallDto(
    @SerialName("call_id") val callId: String,
    @SerialName("room_id") val roomId: String,
    val state: String,
    @SerialName("state_version") val stateVersion: Long = 0,
    @SerialName("caller_id") val callerId: String,
    @SerialName("callee_id") val calleeId: String,
)

@Serializable
data class CallPage(val calls: List<CallDto> = emptyList())

@Serializable
data class CallSignalRequest(
    val kind: String,
    val payload: String,
    @SerialName("sender_seq") val senderSeq: Long,
)

@Serializable
data class CallSignalDto(
    @SerialName("signal_seq") val signalSeq: Long,
    @SerialName("sender_device") val senderDevice: String = "",
    @SerialName("sender_seq") val senderSeq: Long,
    val kind: String,
    val payload: String,
)

@Serializable
data class CallSignalPage(val signals: List<CallSignalDto> = emptyList())

@Serializable
data class CallSignalResult(
    val state: String,
    @SerialName("signal_seq") val signalSeq: Long,
)

@Serializable
data class TurnResponse(
    @SerialName("ice_servers") val iceServers: List<IceServerDto>,
    val ttl: Long = 600,
)

@Serializable
data class IceServerDto(
    val urls: List<String>,
    val username: String? = null,
    val credential: String? = null,
)

@Serializable
data class EmptyCallBody(val marker: Boolean? = null)
