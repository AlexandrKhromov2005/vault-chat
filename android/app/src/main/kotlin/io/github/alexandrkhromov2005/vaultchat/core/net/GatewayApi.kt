package io.github.alexandrkhromov2005.vaultchat.core.net

import okhttp3.RequestBody
import okhttp3.ResponseBody
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.DELETE
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.PATCH
import retrofit2.http.POST
import retrofit2.http.PUT
import retrofit2.http.Path
import retrofit2.http.Query
import retrofit2.http.Streaming
import retrofit2.http.Tag

/**
 * The Gateway's REST API. Calls return [Response] so that [call] can map
 * errors uniformly and token lifetimes can be measured against the
 * response's `Date` header.
 */
interface GatewayApi {
    @POST("api/v1/auth/register")
    suspend fun register(@Body body: RegisterRequest): Response<Registration>

    @POST("api/v1/auth/login")
    suspend fun login(@Body body: LoginRequest): Response<TokenPair>

    @POST("api/v1/auth/email/verification/request")
    suspend fun requestEmailVerification(@Body body: EmailVerificationRequest): Response<EmailAcknowledgement>

    @POST("api/v1/auth/refresh")
    suspend fun refresh(@Body body: RefreshTokenRequest, @Tag progress: RequestProgress): Response<TokenPair>

    @POST("api/v1/auth/logout")
    suspend fun logout(@Body body: RefreshTokenRequest): Response<Unit>

    @GET("api/v1/auth/me")
    suspend fun me(@Header("Authorization") authorization: String): Response<User>

    // Gateway rejects empty cursors and unknown parameters; Retrofit leaves
    // out null queries.

    @GET("api/v1/rooms")
    suspend fun rooms(
        @Header("Authorization") authorization: String,
        @Query("cursor") cursor: String?,
        @Query("limit") limit: Int,
    ): Response<RoomPage>

    @GET("api/v1/rooms/{room_id}")
    suspend fun room(@Header("Authorization") authorization: String, @Path("room_id") roomId: String): Response<RoomDto>

    /** History newest first with [cursor], or catch-up oldest first with [after]; never both. */
    @GET("api/v1/rooms/{room_id}/messages")
    suspend fun messages(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Query("cursor") cursor: String?,
        @Query("after") after: String?,
        @Query("limit") limit: Int,
    ): Response<MessagePage>

    /** Stores a message; a repeat with the same key returns the original (docs/chat/messages.md). */
    @POST("api/v1/rooms/{room_id}/messages")
    suspend fun sendMessage(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Body body: SendMessageRequest,
    ): Response<MessageDto>

    /** Replies to one root message, with the root and the next page cursor. */
    @GET("api/v1/rooms/{room_id}/messages/{message_id}/replies")
    suspend fun listReplies(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Path("message_id") messageId: String,
        @Query("cursor") cursor: String?,
        @Query("after") after: String?,
        @Query("limit") limit: Int,
    ): Response<ThreadPage>

    /** Searches immutable plaintext text in a plain room, newest first (docs/chat/messages.md). */
    @POST("api/v1/rooms/{room_id}/messages/search")
    suspend fun searchMessages(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Body body: MessageSearchRequest,
    ): Response<MessagePage>

    /**
     * Replaces the text of the caller's message from the revision it saw (ADR 0016);
     * a repeat of the current text answers 200 without a change. Answers the message.
     */
    @PATCH("api/v1/rooms/{room_id}/messages/{message_id}")
    suspend fun editMessage(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Path("message_id") messageId: String,
        @Body body: EditMessageRequest,
    ): Response<MessageDto>

    /** Leaves a tombstone of a message; idempotent, answers the tombstone (ADR 0016). */
    @DELETE("api/v1/rooms/{room_id}/messages/{message_id}")
    suspend fun deleteMessage(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Path("message_id") messageId: String,
    ): Response<MessageDto>

    /** Puts one of the caller's reactions; idempotent, answers the aggregate (docs/chat/messages.md). */
    @PUT("api/v1/rooms/{room_id}/messages/{message_id}/reactions/{reaction}")
    suspend fun putReaction(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Path("message_id") messageId: String,
        @Path("reaction") reaction: String,
    ): Response<MessageReactionsDto>

    /** Removes one of the caller's reactions; idempotent, answers the aggregate. */
    @DELETE("api/v1/rooms/{room_id}/messages/{message_id}/reactions/{reaction}")
    suspend fun deleteReaction(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Path("message_id") messageId: String,
        @Path("reaction") reaction: String,
    ): Response<MessageReactionsDto>

    @GET("api/v1/users/{user_id}")
    suspend fun user(@Header("Authorization") authorization: String, @Path("user_id") userId: String): Response<PublicProfile>

    /** Users whose name starts with [query], without the caller. */
    @GET("api/v1/users")
    suspend fun searchUsers(
        @Header("Authorization") authorization: String,
        @Query("query") query: String,
        @Query("limit") limit: Int,
    ): Response<UserPage>

    /** Returns the dialog with a user, creating it the first time; idempotent. */
    @POST("api/v1/rooms/direct")
    suspend fun openDirect(@Header("Authorization") authorization: String, @Body body: OpenDirectRequest): Response<RoomDto>

    /** Creates a channel; not idempotent, so OkHttp must not repeat it. */
    @POST("api/v1/rooms/channels")
    suspend fun createChannel(
        @Header("Authorization") authorization: String,
        @Body body: CreateChannelRequest,
        @Tag once: NotRepeatable,
    ): Response<RoomDto>

    @GET("api/v1/rooms/{room_id}/members")
    suspend fun members(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Query("cursor") cursor: String?,
        @Query("limit") limit: Int,
    ): Response<MemberPage>

    /** The presence annotations of one member page (docs/presence.md); plain and encrypted rooms alike. */
    @GET("api/v1/rooms/{room_id}/presence")
    suspend fun presence(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Query("cursor") cursor: String?,
        @Query("limit") limit: Int,
    ): Response<PresencePage>

    // The membership changes answer 204; see noContent.

    @PUT("api/v1/rooms/{room_id}/members/{user_id}")
    suspend fun addMember(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Path("user_id") userId: String,
    ): Response<Unit>

    @DELETE("api/v1/rooms/{room_id}/members/{user_id}")
    suspend fun removeMember(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Path("user_id") userId: String,
    ): Response<Unit>

    /** Binds this login's push token; answers 204 (docs/push.md). */
    @PUT("api/v1/push/token")
    suspend fun registerPushToken(@Header("Authorization") authorization: String, @Body body: PushTokenRequest): Response<Unit>

    @GET("api/v1/users/{user_id}/device-trust")
    suspend fun deviceTrust(
        @Header("Authorization") authorization: String,
        @Path("user_id") userId: String,
    ): Response<DeviceTrustDto>

    @PUT("api/v1/devices/trust")
    suspend fun publishTrust(
        @Header("Authorization") authorization: String,
        @Body body: DeviceTrustPublishRequest,
        @Tag once: NotRepeatable,
    ): Response<DeviceTrustDto>

    /** Issues a single-use device enrollment challenge; not idempotent, so OkHttp must not repeat it. */
    @POST("api/v1/devices/enrollment/challenge")
    suspend fun beginDeviceEnrollment(
        @Header("Authorization") authorization: String,
        @Body body: DeviceChallengeRequest,
        @Tag once: NotRepeatable,
    ): Response<DeviceChallenge>

    /**
     * Completes device enrollment; same-key completion is idempotent, but
     * [NotRepeatable] prevents silent transport duplication around the
     * single-use challenge/response flow.
     */
    @POST("api/v1/devices/enrollment/complete")
    suspend fun completeDeviceEnrollment(
        @Header("Authorization") authorization: String,
        @Body body: DeviceEnrollmentCompletionRequest,
        @Tag once: NotRepeatable,
    ): Response<DeviceDto>

    /** Returns one of the caller's device records, including revocation state. */
    @GET("api/v1/devices/{device_id}")
    suspend fun device(
        @Header("Authorization") authorization: String,
        @Path("device_id") deviceId: String,
    ): Response<DeviceDto>

    /** Publishes one of the caller's pending key packages; an exact retry at the same ref is idempotent. */
    @PUT("api/v1/devices/{device_id}/key-packages/{ref}")
    suspend fun publishKeyPackage(
        @Header("Authorization") authorization: String,
        @Path("device_id") deviceId: String,
        @Path("ref") ref: String,
        @Body body: KeyPackagePublishRequest,
    ): Response<KeyPackagePublicationDto>

    /** Takes a peer's key package; not repeatable, so each take is sent at most once. */
    @POST("api/v1/rooms/{room_id}/key-packages/take")
    suspend fun takeKeyPackage(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Body body: TakeKeyPackageRequest,
        @Tag once: NotRepeatable,
    ): Response<KeyPackageTakeDto>

    /** Isolated pair-delivery acceptance only; never mounted on the normal Gateway router. */
    @POST("pair-delivery/ack/challenge")
    suspend fun pairDeliveryAckChallenge(
        @Header("Authorization") authorization: String,
        @Body body: RequestBody,
        @Tag once: NotRepeatable,
    ): Response<ResponseBody>

    @POST("pair-delivery/ack")
    suspend fun pairDeliveryAck(
        @Header("Authorization") authorization: String,
        @Body body: RequestBody,
        @Tag once: NotRepeatable,
    ): Response<ResponseBody>

    /** Private owner observation in isolated acceptance only; not a normal Gateway route. */
    @POST("pair-delivery/owner-manifest-status/challenge")
    suspend fun pairDeliveryOwnerManifestStatusChallenge(
        @Header("Authorization") authorization: String,
        @Body body: RequestBody,
        @Tag once: NotRepeatable,
    ): Response<ResponseBody>

    @POST("pair-delivery/owner-manifest-status")
    suspend fun pairDeliveryOwnerManifestStatus(
        @Header("Authorization") authorization: String,
        @Body body: RequestBody,
        @Tag once: NotRepeatable,
    ): Response<ResponseBody>

    /** Permanently revokes one of the caller's devices; answers 204. */
    @DELETE("api/v1/devices/{device_id}")
    suspend fun revokeDevice(
        @Header("Authorization") authorization: String,
        @Path("device_id") deviceId: String,
    ): Response<Unit>

    @DELETE("api/v1/rooms/{room_id}/members/me")
    suspend fun leave(@Header("Authorization") authorization: String, @Path("room_id") roomId: String): Response<Unit>

    /** Uploads one file (FileUpload); not idempotent, and its body is one-shot. Only through [Gateway.transferApi]. */
    @POST("api/v1/rooms/{room_id}/files")
    suspend fun uploadFile(
        @Header("Authorization") authorization: String,
        @Path("room_id") roomId: String,
        @Body body: RequestBody,
    ): Response<FileDto>

    @GET("api/v1/files/{file_id}")
    suspend fun file(@Header("Authorization") authorization: String, @Path("file_id") fileId: String): Response<FileDto>

    /** A file's bytes, read as they arrive; only through [Gateway.transferApi]. */
    @Streaming
    @GET("api/v1/files/{file_id}/content")
    suspend fun fileContent(@Header("Authorization") authorization: String, @Path("file_id") fileId: String): Response<ResponseBody>

    @POST("api/v1/calls")
    suspend fun createCall(@Header("Authorization") authorization: String, @Body body: CreateCallRequest): Response<CallDto>

    @GET("api/v1/calls")
    suspend fun activeCalls(@Header("Authorization") authorization: String): Response<CallPage>

    @GET("api/v1/calls/{call_id}")
    suspend fun call(@Header("Authorization") authorization: String, @Path("call_id") callId: String): Response<CallDto>

    @POST("api/v1/calls/{call_id}/accept")
    suspend fun acceptCall(@Header("Authorization") authorization: String, @Path("call_id") callId: String, @Body body: CallCommand): Response<CallDto>

    @POST("api/v1/calls/{call_id}/reject")
    suspend fun rejectCall(@Header("Authorization") authorization: String, @Path("call_id") callId: String, @Body body: CallCommand): Response<CallDto>

    @POST("api/v1/calls/{call_id}/cancel")
    suspend fun cancelCall(@Header("Authorization") authorization: String, @Path("call_id") callId: String, @Body body: CallCommand): Response<CallDto>

    @POST("api/v1/calls/{call_id}/connected")
    suspend fun connectedCall(@Header("Authorization") authorization: String, @Path("call_id") callId: String, @Body body: CallCommand): Response<CallDto>

    @POST("api/v1/calls/{call_id}/end")
    suspend fun endCall(@Header("Authorization") authorization: String, @Path("call_id") callId: String, @Body body: CallCommand): Response<CallDto>

    @POST("api/v1/calls/{call_id}/heartbeat")
    suspend fun heartbeatCall(@Header("Authorization") authorization: String, @Path("call_id") callId: String, @Body body: CallCommand): Response<CallDto>

    @POST("api/v1/calls/{call_id}/signal")
    suspend fun signalCall(@Header("Authorization") authorization: String, @Path("call_id") callId: String, @Body body: CallSignalRequest): Response<CallSignalResult>

    @GET("api/v1/calls/{call_id}/signals")
    suspend fun callSignals(@Header("Authorization") authorization: String, @Path("call_id") callId: String, @Query("after") after: Long): Response<CallSignalPage>

    @POST("api/v1/calls/{call_id}/turn")
    suspend fun turnCall(@Header("Authorization") authorization: String, @Path("call_id") callId: String, @Body body: EmptyCallBody): Response<TurnResponse>
}

/**
 * Marks a request that the server would act on twice if it were repeated.
 * Its body is sent as one-shot, so OkHttp does not silently send it again
 * after a connection broke while it was being sent or answered.
 */
object NotRepeatable

/** A 204 answer as a [Unit] body, for calls that expect a body. */
fun Response<Unit>.noContent(): Response<Unit> =
    if (isSuccessful && body() == null) Response.success(Unit, raw()) else this

/**
 * Whether a request started to leave the device. Set by [Gateway]'s refresh
 * client when it begins to write the request; a failure before that cannot
 * have reached the server.
 */
class RequestProgress {
    @Volatile
    var sent = false
        internal set
}

fun bearer(accessToken: String): String = "Bearer $accessToken"
