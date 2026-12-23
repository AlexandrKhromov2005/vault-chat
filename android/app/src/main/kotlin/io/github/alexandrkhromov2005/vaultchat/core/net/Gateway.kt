package io.github.alexandrkhromov2005.vaultchat.core.net

import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json
import okhttp3.Authenticator
import okhttp3.Call
import okhttp3.EventListener
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.ResponseBody
import okhttp3.ResponseBody.Companion.asResponseBody
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.Buffer
import okio.BufferedSink
import okio.ForwardingSource
import okio.buffer
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * Creates and caches the Gateway APIs of each server.
 *
 * Every response body is limited to [MAX_RESPONSE_BYTES] while it is read, so
 * that a misbehaving server cannot exhaust memory. [refreshApi] serves only
 * token refresh: OkHttp must not silently repeat it, because each attempt
 * rotates the token, and its deadline must leave time to retry within the
 * server's retry window (see SessionManager). Requests tagged
 * [NotRepeatable] are not repeated by OkHttp either, once they began to be
 * sent. [transferApi] moves file content, with the Gateway's transfer budget
 * and bodies up to a file's size, and closing such a body from another thread
 * stops a read blocked on the network ([CancelOnClose]).
 */
class Gateway(http: OkHttpClient, private val json: Json = GatewayJson) {
    // A WebSocket has no read deadline: the server pings every 30 s, and our
    // own pings drop a connection whose pong does not come back in time.
    private val webSocketHttp = http.newBuilder()
        .readTimeout(0, TimeUnit.SECONDS)
        .pingInterval(WEBSOCKET_PING_SECONDS, TimeUnit.SECONDS)
        .build()

    private val apiHttp = http.newBuilder()
        .addInterceptor(OneShotBodies)
        .addInterceptor(ResponseSizeLimit(MAX_RESPONSE_BYTES))
        .build()
    private val refreshHttp = apiHttp.newBuilder()
        .retryOnConnectionFailure(false)
        .connectTimeout(REFRESH_CONNECT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .callTimeout(REFRESH_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .eventListenerFactory { call ->
            val progress = call.request().tag(RequestProgress::class.java)
            if (progress == null) EventListener.NONE else RequestSentListener(progress)
        }
        .build()

    // The Gateway ends a transfer after 5 minutes, or after 30 s without progress.
    private val transferHttp = http.newBuilder()
        .addInterceptor(CancelOnClose)
        .addInterceptor(OneShotBodies)
        .addInterceptor(ResponseSizeLimit(MAX_TRANSFER_BYTES))
        .readTimeout(TRANSFER_IDLE_SECONDS, TimeUnit.SECONDS)
        .writeTimeout(TRANSFER_IDLE_SECONDS, TimeUnit.SECONDS)
        .callTimeout(TRANSFER_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .build()

    // Requests that must reach the Gateway at most once: neither connection
    // retries, redirects, a 401 follow-up nor a cached answer may repeat them.
    // The proxy authenticator is kept from the base client; only server auth
    // follow-ups are refused here.
    private val onceHttp = apiHttp.newBuilder()
        .retryOnConnectionFailure(false)
        .followRedirects(false)
        .followSslRedirects(false)
        .authenticator(Authenticator.NONE)
        .cache(null)
        .callTimeout(ONCE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .addInterceptor(ResponseSizeLimit(MAX_ONCE_RESPONSE_BYTES))
        .build()

    private val apis = ConcurrentHashMap<ServerAddress, GatewayApi>()
    private val refreshApis = ConcurrentHashMap<ServerAddress, GatewayApi>()
    private val transferApis = ConcurrentHashMap<ServerAddress, GatewayApi>()
    private val onceApis = ConcurrentHashMap<ServerAddress, GatewayApi>()

    fun api(server: ServerAddress): GatewayApi = apis.getOrPut(server) { create(server, apiHttp) }

    fun refreshApi(server: ServerAddress): GatewayApi = refreshApis.getOrPut(server) { create(server, refreshHttp) }

    fun transferApi(server: ServerAddress): GatewayApi = transferApis.getOrPut(server) { create(server, transferHttp) }

    fun onceApi(server: ServerAddress): GatewayApi = onceApis.getOrPut(server) { create(server, onceHttp) }

    /** Opens the event stream; the token is sent in the first frame, never in the URL. */
    fun webSocket(server: ServerAddress, listener: WebSocketListener): WebSocket =
        webSocketHttp.newWebSocket(Request.Builder().url(server.url.resolve("api/v1/ws")!!).build(), listener)

    private fun create(server: ServerAddress, client: OkHttpClient): GatewayApi = Retrofit.Builder()
        .baseUrl(server.url)
        .client(client)
        .addConverterFactory(json.asConverterFactory("application/json".toMediaType()))
        .build()
        .create(GatewayApi::class.java)

    companion object {
        /** API responses are small JSON documents; file content uses [transferApi]. */
        const val MAX_RESPONSE_BYTES = 1024L * 1024

        /** The largest file (docs/media/files.md). */
        const val MAX_TRANSFER_BYTES = 10L * 1024 * 1024

        /** At-most-once API responses are small JSON documents; keep them tightly bounded. */
        const val MAX_ONCE_RESPONSE_BYTES = 48L * 1024

        /** Bound the whole non-repeatable request, including a stalled response. */
        private const val ONCE_TIMEOUT_SECONDS = 15L

        // The Gateway's transfer budget (internal/shared/transfer); a little
        // more, so that its own answer arrives first.
        const val TRANSFER_TIMEOUT_SECONDS = 5 * 60L + 15
        const val TRANSFER_IDLE_SECONDS = 35L

        /** Gateway's own budget is 10 s; a refresh that takes longer is retried. */
        const val REFRESH_TIMEOUT_SECONDS = 10L

        /** Our pings; the Gateway drops connections that miss its own pings within 10 s. */
        const val WEBSOCKET_PING_SECONDS = 30L

        // Leaves time for an immediate repeat within the call deadline.
        private const val REFRESH_CONNECT_TIMEOUT_SECONDS = 5L
    }
}

val GatewayJson = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
}

/** A successful response: its body and the server's `Date` header, if any. */
class Success<T>(val body: T, val serverDateMillis: Long?)

/**
 * Runs a Gateway request and returns its successful body, or throws
 * [ApiException] for an error response, a broken connection or a response
 * that is not what the API describes.
 */
suspend fun <T : Any> call(request: suspend () -> Response<T>): Success<T> {
    val response = execute(request)
    val body = response.body()
        ?: throw ApiException(response.code(), ApiException.INVALID_RESPONSE, "empty response")
    return Success(body, response.headers().getDate("Date")?.time)
}

/** Like [call], for requests answered with 204 No Content. */
suspend fun callNoContent(request: suspend () -> Response<Unit>) {
    execute(request)
}

/** Sends the request; returns only successful responses. */
private suspend fun <T> execute(request: suspend () -> Response<T>): Response<T> {
    val response = try {
        request()
    } catch (e: CancellationException) {
        throw e
    } catch (e: ResponseTooLargeException) {
        throw ApiException(0, ApiException.INVALID_RESPONSE, "response too large", cause = e)
    } catch (e: IOException) {
        throw ApiException(0, ApiException.NETWORK, "network failure", cause = e)
    } catch (e: IllegalArgumentException) {
        // kotlinx.serialization reports malformed JSON and missing fields
        // with SerializationException, a subclass.
        throw ApiException(200, ApiException.INVALID_RESPONSE, "malformed response", cause = e)
    }
    if (!response.isSuccessful) throw response.toApiException()
    return response
}

// An error envelope is a few hundred bytes; a longer error body is not parsed.
private const val MAX_ERROR_BODY_BYTES = 16L * 1024

internal fun Response<*>.toApiException(): ApiException {
    val envelope = errorBody()?.let(::parseEnvelope)
    return ApiException(
        status = code(),
        code = envelope?.code ?: ApiException.HTTP_ERROR,
        message = envelope?.message ?: "HTTP ${code()}",
        retryAfterSeconds = headers()["Retry-After"]?.trim()?.toLongOrNull()?.takeIf { it >= 0 },
    )
}

private fun parseEnvelope(body: ResponseBody): ErrorBody? = try {
    body.use {
        val source = it.source()
        if (source.request(MAX_ERROR_BODY_BYTES + 1)) {
            null
        } else {
            GatewayJson.decodeFromString(ErrorEnvelope.serializer(), source.readUtf8()).error
        }
    }
} catch (e: IOException) {
    null
} catch (e: IllegalArgumentException) {
    // Not the Gateway's envelope.
    null
}

private class RequestSentListener(private val progress: RequestProgress) : EventListener() {
    override fun requestHeadersStart(call: Call) {
        progress.sent = true
    }
}

/**
 * Sends the body of a [NotRepeatable] request as one-shot. OkHttp repeats a
 * request on a fresh connection when the old one fails, even after the
 * request was sent, unless its body is one-shot; a failure before sending
 * still allows the repeat, since the server cannot have seen it.
 */
internal object OneShotBodies : Interceptor {
    override fun intercept(chain: Interceptor.Chain): okhttp3.Response {
        val request = chain.request()
        val body = request.body
        if (body == null || request.tag(NotRepeatable::class.java) == null) return chain.proceed(request)
        return chain.proceed(request.newBuilder().method(request.method, OneShotBody(body)).build())
    }
}

private class OneShotBody(private val body: RequestBody) : RequestBody() {
    override fun contentType() = body.contentType()

    override fun contentLength() = body.contentLength()

    override fun writeTo(sink: BufferedSink) = body.writeTo(sink)

    override fun isOneShot() = true
}

/**
 * Makes a response body safe to close from another thread while it is read.
 * A read blocks on the socket, and OkHttp's sources must not be closed under
 * a read; cancelling the call closes the socket, which ends the read with an
 * IOException. A body read to its end has released its connection by then,
 * so that the connection stays in the pool.
 */
internal object CancelOnClose : Interceptor {
    override fun intercept(chain: Interceptor.Chain): okhttp3.Response {
        val response = chain.proceed(chain.request())
        return response.newBuilder().body(CancellableBody(response.body, chain.call())).build()
    }
}

private class CancellableBody(private val body: ResponseBody, private val call: Call) : ResponseBody() {
    private val lock = Any()

    // Guarded by lock, as are reads, so that the body is closed only between them.
    private var closed = false

    private val source = object : ForwardingSource(body.source()) {
        override fun read(sink: Buffer, byteCount: Long): Long = synchronized(lock) {
            if (closed) throw IOException("closed")
            super.read(sink, byteCount)
        }

        override fun close() = this@CancellableBody.close()
    }.buffer()

    override fun contentType() = body.contentType()

    override fun contentLength() = body.contentLength()

    override fun source() = source

    override fun close() {
        call.cancel()
        synchronized(lock) {
            if (!closed) {
                closed = true
                body.close()
            }
        }
    }
}

class ResponseTooLargeException(limit: Long) : IOException("response body exceeds $limit bytes")

/**
 * Fails reading a response body beyond [maxBytes]. It counts decoded bytes,
 * so a compressed body cannot expand past the limit either.
 */
internal class ResponseSizeLimit(private val maxBytes: Long) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): okhttp3.Response {
        val response = chain.proceed(chain.request())
        val body = response.body
        if (body.contentLength() > maxBytes) {
            response.close()
            throw ResponseTooLargeException(maxBytes)
        }
        val limited = object : ForwardingSource(body.source()) {
            private var total = 0L

            override fun read(sink: Buffer, byteCount: Long): Long {
                val read = super.read(sink, byteCount)
                if (read > 0) {
                    total += read
                    if (total > maxBytes) throw ResponseTooLargeException(maxBytes)
                }
                return read
            }
        }
        return response.newBuilder()
            .body(limited.buffer().asResponseBody(body.contentType(), body.contentLength()))
            .build()
    }
}
