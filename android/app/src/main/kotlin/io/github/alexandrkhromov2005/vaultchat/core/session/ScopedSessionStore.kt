package io.github.alexandrkhromov2005.vaultchat.core.session

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers

/** A device login belongs to one exact normalised origin and account, never a display label. */
class ServerAccountScope private constructor(val server: ServerAddress, val userId: String) {
    private val binding = "${server}\u0000$userId".encodeToByteArray()
    private val id = MessageDigest.getInstance("SHA-256").digest(binding).joinToString("") { "%02x".format(it) }
    val fileName: String get() = "session-v2-$id.bin"
    val keyAlias: String get() = "vault-chat-session-v2-$id"
    internal fun associatedData(): ByteArray = "vault-chat session v2\u0000".encodeToByteArray() + binding

    internal fun accepts(session: StoredSession): Boolean =
        session.server == server.toString() && session.userId == userId

    override fun equals(other: Any?): Boolean = other is ServerAccountScope && other.server == server && other.userId == userId
    override fun hashCode(): Int = 31 * server.hashCode() + userId.hashCode()

    companion object {
        fun of(server: ServerAddress, userId: String): ServerAccountScope {
            require(userId.isNotBlank() && userId.length <= 256 && userId.none { it.isISOControl() }) { "invalid account identity" }
            return ServerAccountScope(server, userId)
        }
    }
}

/**
 * A fixed account store. Its selection cannot change while an asynchronous
 * refresh is in flight. A misplaced or tampered plaintext never becomes a
 * session on another origin, even if a delegate unexpectedly returns it.
 */
class ScopedSessionStore(private val scope: ServerAccountScope, private val delegate: SessionStore) : SessionStore {
    override suspend fun load(): StoredSession? {
        val stored = delegate.load() ?: return null
        if (!scope.accepts(stored)) throw UnreadableSessionException("session scope mismatch")
        return stored
    }

    override suspend fun save(session: StoredSession) {
        require(scope.accepts(session)) { "stored session scope mismatch" }
        delegate.save(session)
    }

    override suspend fun clear() = delegate.clear()

    companion object {
        /** Uses a separate file, separate Keystore alias and scope-bound AEAD for every account. */
        fun encrypted(
            directory: File,
            scope: ServerAccountScope,
            cipher: (String) -> SessionCipher,
            io: CoroutineDispatcher = Dispatchers.IO,
        ): ScopedSessionStore = ScopedSessionStore(scope,
            EncryptedFileSessionStore(File(directory, scope.fileName), cipher(scope.keyAlias), io, scope.associatedData()))
    }
}
