package io.github.alexandrkhromov2005.vaultchat.core.device

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.LinkOption
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext

/** Generic owner-lock rejection without filesystem details. */
internal class PairStateOwnerLockException : Exception("pair state owner lock unavailable")

/**
 * Internal single-owner lock for future pair-state lifecycle coordination.
 *
 * The lock file is the stable sibling `.<journal-db-name>.owner.lock` derived
 * from [PairStateWrappingKeyStore.journalDatabaseFile]. Base lock operations
 * never create or open the journal database, access wrapping keys, perform
 * journal operations or drive UI; [withJournalKeys] only coordinates scoped
 * key access through the paired store while this lock is held. Callers must
 * provide protected, no-backup directories; this class does not claim symlink
 * protection.
 *
 * In-process serialization uses a shared bounded stripe of coroutine mutexes
 * keyed by the normalized lock-file path, and the OS lock is a non-blocking
 * exclusive [java.nio.channels.FileChannel] lock. Nested/reentrant acquisition
 * and hash-stripe collisions fail fast with [PairStateOwnerLockException]
 * instead of waiting or deadlocking. The lock file is opened read/write, is
 * never truncated or deleted. Cooperative callers must not open the lock file
 * on separate channels outside this primitive. Parent-creation or file-lock failures fail
 * closed. [CancellationException] and [DeviceIdentityException] propagate
 * unchanged; other failures become a generic [PairStateOwnerLockException].
 */
internal class PairStateOwnerLock(
    private val store: PairStateWrappingKeyStore,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    internal val lockFile: File = run {
        val databaseFile = store.journalDatabaseFile
        val journalRoot = requireNotNull(databaseFile.parentFile) {
            "pair-state journal database must have a directory"
        }
        File(journalRoot, ".${databaseFile.name}.owner.lock")
    }

    private val stripe: Mutex
        get() = PROCESS_LOCKS[
            Math.floorMod(lockFile.absoluteFile.normalize().path.hashCode(), PROCESS_LOCKS.size),
        ]

    /**
     * Runs a synchronous [block] while holding the single-owner lock.
     *
     * Coroutine activity and session validity are checked before locking, before
     * [block], and after [block] while the lock is still held. [block] executes
     * on [io] without suspending, so no suspension occurs while the file lock is
     * held. Future transaction integration must explicitly handle an uncertain
     * commit: an exception after [block] (for example cancellation or session
     * invalidation) means the result is not delivered even if the callback's
     * durable side effect already committed, and callers cannot assume rollback.
     */
    suspend fun <T> withLock(block: () -> T): T = withOwner { block() }

    /**
     * Loads or provisions all pair-state journal keys under the owner lock,
     * then invokes synchronous [block] with temporary key views. The owner
     * lock remains held until all temporary keys are wiped. [block] must not
     * retain or return any provided array. Only internal key loading may
     * suspend while the owner lock is held; the callback is synchronous.
     * Any failure or cancellation after the callback starts is not proof of
     * rollback; callers must reopen and inspect the actual committed state.
     */
    internal suspend fun <T> withJournalKeys(
        block: (stateKey: ByteArray, outboxKey: ByteArray, inboxKey: ByteArray) -> T,
    ): T = withOwner { store.withJournalKeys(block) }

    /** Recovery-only: absence of the DB must never provision keys or create a journal/lock directory. */
    internal suspend fun <T> withExistingJournalKeys(
        block: (stateKey: ByteArray, outboxKey: ByteArray, inboxKey: ByteArray) -> T,
    ): T {
        requireExistingJournalFile(store.journalDatabaseFile)
        return withOwner {
            requireExistingJournalFile(store.journalDatabaseFile)
            store.withJournalKeys(allowCreate = false, block = block)
        }
    }

    private suspend fun <T> withOwner(block: suspend () -> T): T {
        return try {
            currentCoroutineContext().ensureActive()
            store.requireActiveSession()
            withContext(io) {
                val ownerContext = currentCoroutineContext()
                ownerContext.ensureActive()
                store.requireActiveSession()
                val currentStripe = stripe
                if (!currentStripe.tryLock()) fail()
                try {
                    withFileLock {
                        ownerContext.ensureActive()
                        store.requireActiveSession()
                        val result = block()
                        ownerContext.ensureActive()
                        store.requireActiveSession()
                        result
                    }
                } finally {
                    currentStripe.unlock()
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: DeviceIdentityException) {
            throw e
        } catch (e: PairStateOwnerLockException) {
            throw e
        } catch (_: Exception) {
            fail()
        }
    }

    private suspend fun <T> withFileLock(action: suspend () -> T): T {
        ensureDirectory()
        return RandomAccessFile(lockFile, "rw").use { handle ->
            val lock = try {
                handle.channel.tryLock()
            } catch (_: OverlappingFileLockException) {
                fail()
            } catch (_: IOException) {
                fail()
            } ?: fail()
            try {
                action()
            } finally {
                runCatching { lock.release() }
            }
        }
    }

    private fun ensureDirectory() {
        val root = lockFile.parentFile ?: fail()
        if (!root.isDirectory) {
            root.mkdirs()
            if (!root.isDirectory) fail()
        }
    }

    private fun fail(): Nothing = throw PairStateOwnerLockException()

    private companion object {
        // Fixed stripes keep in-process serialization bounded; the OS file lock
        // still enforces one owner across processes.
        private val PROCESS_LOCKS = Array(64) { Mutex() }
    }
}

/** Protected no-backup directory is caller-owned; symlink/sidecars fail closed, no hostile same-UID claim. */
internal fun requireExistingJournalFile(file: File) {
    if (!Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) throw PairStateOwnerLockException()
    for (suffix in listOf("-wal", "-shm")) {
        if (Files.exists(File(file.path + suffix).toPath(), LinkOption.NOFOLLOW_LINKS)) throw PairStateOwnerLockException()
    }
    val rollback = File(file.path + "-journal").toPath()
    if (Files.exists(rollback, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(rollback, LinkOption.NOFOLLOW_LINKS)) {
        throw PairStateOwnerLockException()
    }
}
