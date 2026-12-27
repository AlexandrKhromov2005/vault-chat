package io.github.alexandrkhromov2005.vaultchat.core.session

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** Private account-index metadata. Refresh tokens never enter the index. */
@Serializable
data class ServerAccountReference(val server: String, val userId: String) {
    internal fun scope(allowLocalCleartext: Boolean): ServerAccountScope {
        val parsed = ServerAddress.parse(server, allowLocalCleartext)
        require(parsed.toString() == server) { "noncanonical account origin" }
        return ServerAccountScope.of(parsed, userId)
    }

    companion object {
        internal fun of(scope: ServerAccountScope) = ServerAccountReference(scope.server.toString(), scope.userId)
    }
}

@Serializable
data class AccountSessionIndex(
    val version: Int = 1,
    val accounts: List<ServerAccountReference> = emptyList(),
    val selected: ServerAccountReference? = null,
) {
    internal fun validate(allowLocalCleartext: Boolean): AccountSessionIndex {
        require(version == 1 && accounts.size <= 32 && accounts.toSet().size == accounts.size &&
            (selected == null || selected in accounts)) { "invalid account index" }
        accounts.forEach { it.scope(allowLocalCleartext) }
        return this
    }
}

interface AccountIndexStore {
    suspend fun load(): AccountSessionIndex?
    suspend fun save(index: AccountSessionIndex)
}

/**
 * The selected account pointer is atomically committed independently of token files.
 * An unreadable index is an explicit failure, never an empty index that would
 * implicitly delete or overwrite old account data.
 */
class EncryptedAccountIndexStore(
    private val file: File,
    private val cipher: SessionCipher,
    private val allowLocalCleartext: Boolean,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : AccountIndexStore {
    override suspend fun load(): AccountSessionIndex? = withContext(io) {
        if (!file.exists()) return@withContext null
        if (file.length() !in 1..MAX_FILE_BYTES) throw UnreadableSessionException("invalid account index size")
        val decrypted = cipher.decrypt(file.readBytes(), AAD)
        json.decodeFromString(AccountSessionIndex.serializer(), decrypted.decodeToString()).validate(allowLocalCleartext)
    }

    override suspend fun save(index: AccountSessionIndex) = withContext(io) {
        val checked = index.validate(allowLocalCleartext)
        val plaintext = json.encodeToString(AccountSessionIndex.serializer(), checked).encodeToByteArray()
        val encrypted = cipher.encrypt(plaintext, AAD)
        require(encrypted.size.toLong() <= MAX_FILE_BYTES) { "account index exceeds size bound" }
        val temporary = File(file.parentFile, file.name + ".tmp")
        FileOutputStream(temporary).use { it.write(encrypted); it.fd.sync() }
        Files.move(temporary.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        Unit
    }

    companion object {
        const val KEY_ALIAS = "vault-chat-account-index-v1"
        const val FILE_NAME = "account-index.bin"
        private const val MAX_FILE_BYTES = 64L * 1024
        private val AAD = "vault-chat account index v1".encodeToByteArray()
        private val json = Json { ignoreUnknownKeys = false }
    }
}

/** A fixed store and its readback; switching the registry never retargets this store. */
class AccountSessionBinding internal constructor(val scope: ServerAccountScope, val store: SessionStore, val stored: StoredSession)

/**
 * Local transaction coordinator. No network, UI, push or call side effects.
 * The caller must fence/finish the old SessionManager generation and bind new
 * callbacks only after selection succeeds. Tokens are persisted and verified
 * before the active pointer changes; a failed pointer write must not switch.
 */
class AccountSessionRegistry(
    private val indexStore: AccountIndexStore,
    private val open: (ServerAccountScope) -> ScopedSessionStore,
    private val allowLocalCleartext: Boolean,
) {
    private val lock = Mutex()

    private suspend fun index(): AccountSessionIndex =
        (indexStore.load() ?: AccountSessionIndex()).validate(allowLocalCleartext)

    /** Reconcile an ambiguous atomic write by reading the actual selected pointer. */
    private suspend fun commitIndex(next: AccountSessionIndex) = withContext(NonCancellable) {
        val failure = runCatching { indexStore.save(next) }.exceptionOrNull()
        val stored = try { indexStore.load()?.validate(allowLocalCleartext) }
        catch (e: Exception) { throw UnreadableSessionException("cannot reconcile account index write", e) }
        if (stored != next) throw failure ?: UnreadableSessionException("account index readback differs")
        Unit
    }

    private suspend fun binding(ref: ServerAccountReference): AccountSessionBinding? {
        val scope = ref.scope(allowLocalCleartext)
        val store = open(scope)
        val stored = store.load() ?: return null
        if (!scope.accepts(stored)) throw UnreadableSessionException("account registry scope mismatch")
        return AccountSessionBinding(scope, store, stored)
    }

    suspend fun accounts(): List<ServerAccountReference> = lock.withLock { index().accounts.toList() }

    suspend fun restoreSelected(): AccountSessionBinding? = lock.withLock {
        index().selected?.let { binding(it) }
    }

    /** Read the target before committing the new selection. Unavailable target leaves old selection intact. */
    suspend fun select(ref: ServerAccountReference): AccountSessionBinding? = lock.withLock {
        val current = index()
        require(ref in current.accounts) { "unknown account" }
        val target = binding(ref) ?: return@withLock null
        if (current.selected != ref) commitIndex(current.copy(selected = ref))
        target
    }

    suspend fun saveAndSelect(stored: StoredSession): AccountSessionBinding = lock.withLock {
        val current = index()
        save(current, stored)
    }

    private suspend fun save(current: AccountSessionIndex, stored: StoredSession): AccountSessionBinding {
        val ref = ServerAccountReference(stored.server, stored.userId)
        val scope = ref.scope(allowLocalCleartext)
        val next = current.copy(accounts = if (ref in current.accounts) current.accounts else current.accounts + ref,
            selected = ref).validate(allowLocalCleartext)
        val target = open(scope)
        val previous = target.load()
        target.save(stored)
        if (target.load() != stored) throw UnreadableSessionException("account session readback differs")
        if (next != current) {
            try {
                commitIndex(next)
            } catch (failure: Exception) {
                // Restore an existing inactive account only if the previous
                // index and the exact replacement are both independently read
                // back. An ambiguous pointer is not safe to roll back.
                withContext(NonCancellable) {
                    val original = runCatching { indexStore.load()?.validate(allowLocalCleartext) }.getOrNull()
                    if (original == current && previous != null && target.load() == stored) target.save(previous)
                }
                throw failure
            }
        }
        return AccountSessionBinding(scope, target, stored)
    }

    /** Clear active pointer only, preserving every separate account file for later switching. */
    suspend fun deactivate() = lock.withLock {
        val current = index()
        if (current.selected != null) commitIndex(current.copy(selected = null))
    }

    /** Explicit account removal; other account files and keys are untouched. */
    suspend fun forget(ref: ServerAccountReference) = lock.withLock {
        val current = index()
        require(ref in current.accounts) { "unknown account" }
        commitIndex(current.copy(accounts = current.accounts.filterNot { it == ref },
            selected = current.selected?.takeUnless { it == ref }))
        open(ref.scope(allowLocalCleartext)).clear()
    }

    /**
     * Idempotent legacy migration: a verified scoped file and committed index
     * precede destruction of the old key/file. If a crash leaves both copies,
     * a present index is authoritative and the legacy file is never reused.
     */
    suspend fun migrateLegacy(legacy: SessionStore): AccountSessionBinding? = lock.withLock {
        val existing = indexStore.load()?.validate(allowLocalCleartext)
        if (existing != null) return@withLock existing.selected?.let { binding(it) }
        val old = legacy.load() ?: return@withLock null
        val canonical = ServerAddress.parse(old.server, allowLocalCleartext).toString()
        val target = save(AccountSessionIndex(), old.copy(server = canonical))
        legacy.clear()
        target
    }
}
