package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PairStateOwnerLockTest {
    private val dir = Files.createTempDirectory("vault-pair-owner-lock").toFile()
    private val server = "https://vault.example"
    private val account = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val device = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val peerAccount = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    private val peerDevice = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    private val room = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
    private val group = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    private val cipher = SyntheticJceCipher()

    private fun wrapper(
        root: File = File(dir, "keys"),
        journalRoot: File = File(dir, "journal"),
        checkSession: () -> Unit = {},
    ) = PairStateWrappingKeyStore(
        root, journalRoot, server, account, device, peerAccount, peerDevice,
        room, group, cipher, checkSession,
    )

    private fun ownerLock(store: PairStateWrappingKeyStore = wrapper()): PairStateOwnerLock =
        PairStateOwnerLock(store)

    private suspend fun expectOwnerLockFailure(block: suspend () -> Any?): PairStateOwnerLockException {
        try {
            block()
        } catch (e: PairStateOwnerLockException) {
            return e
        }
        throw AssertionError("expected PairStateOwnerLockException")
    }

    @After fun cleanup() { dir.deleteRecursively() }

    @Test fun derivedLockFileIsStableSiblingAndOnlyLockAndParentAreCreated() = runBlocking {
        val store = wrapper()
        val lock = ownerLock(store)
        val sameScope = ownerLock(wrapper())

        assertEquals(store.journalDatabaseFile.parentFile, lock.lockFile.parentFile)
        assertEquals(".${store.journalDatabaseFile.name}.owner.lock", lock.lockFile.name)
        assertEquals(
            lock.lockFile.absoluteFile.normalize().path,
            sameScope.lockFile.absoluteFile.normalize().path,
        )

        val result = lock.withLock { "stable-result" }

        assertEquals("stable-result", result)
        assertTrue(lock.lockFile.isFile)
        assertEquals(setOf(lock.lockFile.name), lock.lockFile.parentFile.list()!!.toSet())
        assertEquals(setOf(lock.lockFile.parentFile.name), dir.list()!!.toSet())
        assertFalse(store.journalDatabaseFile.exists())
        assertFalse(File(dir, "keys").exists())
        assertEquals(0, cipher.encryptCalls)
        assertEquals(0, cipher.decryptCalls)
    }

    @Test fun lockFileIsNotTruncatedOrDeleted() = runBlocking {
        val lock = ownerLock()
        val parent = requireNotNull(lock.lockFile.parentFile)
        assertTrue(parent.mkdirs() || parent.isDirectory)
        val original = byteArrayOf(0x00, 0x11, 0x22, 0x7f, 0x55)
        lock.lockFile.writeBytes(original)

        val result = lock.withLock {
            assertTrue(lock.lockFile.isFile)
            "unchanged-result"
        }

        assertEquals("unchanged-result", result)
        assertTrue(lock.lockFile.isFile)
        assertArrayEquals(original, lock.lockFile.readBytes())

        withTimeout(5_000) {
            expectOwnerLockFailure {
                lock.withLock { throw IllegalStateException("expected failure") }
            }
        }
        assertTrue(lock.lockFile.isFile)
        assertArrayEquals(original, lock.lockFile.readBytes())
    }

    @Test fun independentCoroutineSameScopeFailsFastWhileFirstLockHeld() = runBlocking {
        val first = ownerLock()
        val second = ownerLock()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val held = async(Dispatchers.IO) {
            first.withLock {
                entered.countDown()
                if (!release.await(5, TimeUnit.SECONDS)) error("timed out waiting to release first lock")
                "first-result"
            }
        }
        try {
            assertTrue("first callback did not start", entered.await(5, TimeUnit.SECONDS))
            var secondCalled = false
            val failure = withTimeout(5_000) {
                async(Dispatchers.IO) {
                    expectOwnerLockFailure {
                        second.withLock {
                            secondCalled = true
                            "must-not-run"
                        }
                    }
                }.await()
            }
            assertEquals("pair state owner lock unavailable", failure.message)
            assertFalse(secondCalled)
        } finally {
            release.countDown()
        }
        assertEquals("first-result", withTimeout(5_000) { held.await() })
    }

    @Test fun externalFileChannelLockRejectsWithoutCallbackThenReacquiresAfterRelease() = runBlocking {
        val lock = ownerLock()
        val parent = requireNotNull(lock.lockFile.parentFile)
        assertTrue(parent.mkdirs() || parent.isDirectory)
        FileChannel.open(
            lock.lockFile.toPath(),
            StandardOpenOption.CREATE,
            StandardOpenOption.READ,
            StandardOpenOption.WRITE,
        ).use { channel ->
            val held = channel.tryLock() ?: throw AssertionError("could not acquire external lock")
            try {
                var callbackCalled = false
                val failure = withTimeout(5_000) {
                    expectOwnerLockFailure {
                        lock.withLock {
                            callbackCalled = true
                            "must-not-run"
                        }
                    }
                }
                assertEquals("pair state owner lock unavailable", failure.message)
                assertFalse(callbackCalled)
            } finally {
                held.release()
            }
        }

        val result = withTimeout(5_000) { lock.withLock { "reacquired-result" } }
        assertEquals("reacquired-result", result)
    }

    @Test fun reentrantRunBlockingAcquisitionFailsFast() = runBlocking {
        val lock = ownerLock()
        var outerCalled = false
        var innerCalled = false
        val failure = withTimeout(5_000) {
            expectOwnerLockFailure {
                lock.withLock {
                    outerCalled = true
                    runBlocking {
                        lock.withLock {
                            innerCalled = true
                            "nested-result"
                        }
                    }
                    "outer-result"
                }
            }
        }

        assertTrue(outerCalled)
        assertFalse(innerCalled)
        assertEquals("pair state owner lock unavailable", failure.message)
        assertEquals(
            "reacquired-result",
            withTimeout(5_000) { lock.withLock { "reacquired-result" } },
        )
    }

    @Test fun callbackExceptionReleasesLockAndSuppressesResultWithoutRollback() = runBlocking {
        val lock = ownerLock()
        var sideEffect = false
        var delivered: String? = null
        val failure = withTimeout(5_000) {
            expectOwnerLockFailure {
                delivered = lock.withLock {
                    sideEffect = true
                    throw IllegalStateException("callback detail must not leak")
                }
            }
        }

        // No rollback is claimed: the callback's side effect remains visible.
        assertTrue(sideEffect)
        assertNull(delivered)
        assertEquals("pair state owner lock unavailable", failure.message)
        // Coroutine stack-trace recovery may wrap the same generic exception;
        // never allow an original filesystem or callback exception to escape.
        assertTrue(generateSequence<Throwable>(failure) { it.cause }.all {
            it is PairStateOwnerLockException && it.message == "pair state owner lock unavailable"
        })
        assertFalse(failure.message.orEmpty().contains("callback detail must not leak"))
        assertEquals(
            "reacquired-result",
            withTimeout(5_000) { lock.withLock { "reacquired-result" } },
        )
    }

    @Test fun sessionInvalidatedDuringCallbackReleasesLockAndSuppressesResultWithoutRollback() = runBlocking {
        var invalidated = false
        val lock = PairStateOwnerLock(
            wrapper(checkSession = { if (invalidated) throw DeviceIdentityUnauthenticatedException() }),
        )
        var callbackCalled = false
        var sideEffect = false
        var delivered: String? = null
        val failure = withTimeout(5_000) {
            try {
                delivered = lock.withLock {
                    callbackCalled = true
                    sideEffect = true
                    invalidated = true
                    "must-not-deliver"
                }
                null
            } catch (e: DeviceIdentityUnauthenticatedException) {
                e
            }
        }

        assertTrue(callbackCalled)
        assertTrue(sideEffect)
        assertNull(delivered)
        assertTrue(failure is DeviceIdentityUnauthenticatedException)
        invalidated = false
        assertEquals(
            "reacquired-result",
            withTimeout(5_000) { lock.withLock { "reacquired-result" } },
        )
    }

    @Test fun cancellationDuringCallbackReleasesLockAndSuppressesResultWithoutRollback() = runBlocking {
        val lock = ownerLock()
        var callbackCalled = false
        var sideEffect = false
        val outcome = withTimeout(5_000) {
            val task = async(Dispatchers.IO) {
                val job = coroutineContext[Job]!!
                lock.withLock {
                    callbackCalled = true
                    sideEffect = true
                    job.cancel()
                    "must-not-deliver"
                }
            }
            try {
                Result.success(task.await())
            } catch (e: CancellationException) {
                Result.failure(e)
            }
        }

        assertTrue(callbackCalled)
        assertTrue(sideEffect)
        assertTrue(outcome.isFailure)
        assertTrue(outcome.exceptionOrNull() is CancellationException)
        assertNull(outcome.getOrNull())
        assertEquals(
            "reacquired-result",
            withTimeout(5_000) { lock.withLock { "reacquired-result" } },
        )
    }

    @Test fun invalidParentPathFailsWithGenericExceptionWithoutFilesystemDetail() = runBlocking {
        val invalidParent = File(dir, "journal-is-a-file")
        val original = "not a directory".encodeToByteArray()
        invalidParent.writeBytes(original)
        val store = wrapper(journalRoot = invalidParent)
        val lock = ownerLock(store)
        var callbackCalled = false

        val failure = withTimeout(5_000) {
            expectOwnerLockFailure {
                lock.withLock {
                    callbackCalled = true
                    "must-not-run"
                }
            }
        }

        assertFalse(callbackCalled)
        assertEquals("pair state owner lock unavailable", failure.message)
        // Coroutine stack-trace recovery may wrap the same generic exception;
        // never allow an original filesystem or callback exception to escape.
        assertTrue(generateSequence<Throwable>(failure) { it.cause }.all {
            it is PairStateOwnerLockException && it.message == "pair state owner lock unavailable"
        })
        assertFalse(failure.message.orEmpty().contains(invalidParent.path))
        assertFalse(failure.message.orEmpty().contains(store.journalDatabaseFile.name))
        assertTrue(invalidParent.isFile)
        assertArrayEquals(original, invalidParent.readBytes())
    }

    @Test fun withJournalKeysLoadsDistinctTemporaryKeysAndWipesThemAcrossReopenAndFailure() = runBlocking {
        val store = wrapper()
        val lock = ownerLock(store)
        var stateRef = ByteArray(0)
        var outboxRef = ByteArray(0)
        var inboxRef = ByteArray(0)
        var state = ByteArray(0)
        var outbox = ByteArray(0)
        var inbox = ByteArray(0)
        var reopenedState = ByteArray(0)
        var reopenedOutbox = ByteArray(0)
        var reopenedInbox = ByteArray(0)
        try {
            val result = withTimeout(5_000) {
                lock.withJournalKeys { stateKey, outboxKey, inboxKey ->
                    stateRef = stateKey
                    outboxRef = outboxKey
                    inboxRef = inboxKey
                    state = stateKey.copyOf()
                    outbox = outboxKey.copyOf()
                    inbox = inboxKey.copyOf()
                    "keys-loaded"
                }
            }

            assertEquals("keys-loaded", result)
            listOf(stateRef, outboxRef, inboxRef).forEach { ref ->
                assertTrue(ref.all { it == 0.toByte() })
            }
            listOf(state, outbox, inbox).forEach { key ->
                assertEquals(32, key.size)
                assertTrue(key.any { it != 0.toByte() })
            }
            assertEquals(3, setOf(state.toList(), outbox.toList(), inbox.toList()).size)
            assertFalse(store.journalDatabaseFile.exists())

            var failedStateRef = ByteArray(0)
            var failedOutboxRef = ByteArray(0)
            var failedInboxRef = ByteArray(0)
            var failedCalled = false
            val failure = withTimeout(5_000) {
                expectOwnerLockFailure {
                    lock.withJournalKeys { stateKey, outboxKey, inboxKey ->
                        failedCalled = true
                        failedStateRef = stateKey
                        failedOutboxRef = outboxKey
                        failedInboxRef = inboxKey
                        throw IllegalStateException("synthetic callback failure")
                    }
                }
            }
            assertTrue(failedCalled)
            assertEquals("pair state owner lock unavailable", failure.message)
            listOf(failedStateRef, failedOutboxRef, failedInboxRef).forEach { ref ->
                assertTrue(ref.all { it == 0.toByte() })
            }
            assertFalse(store.journalDatabaseFile.exists())

            val reopened = wrapper()
            val reopenedLock = ownerLock(reopened)
            var reopenedStateRef = ByteArray(0)
            var reopenedOutboxRef = ByteArray(0)
            var reopenedInboxRef = ByteArray(0)
            val reopenedResult = withTimeout(5_000) {
                reopenedLock.withJournalKeys { stateKey, outboxKey, inboxKey ->
                    reopenedStateRef = stateKey
                    reopenedOutboxRef = outboxKey
                    reopenedInboxRef = inboxKey
                    reopenedState = stateKey.copyOf()
                    reopenedOutbox = outboxKey.copyOf()
                    reopenedInbox = inboxKey.copyOf()
                    "reopened"
                }
            }
            assertEquals("reopened", reopenedResult)
            listOf(reopenedStateRef, reopenedOutboxRef, reopenedInboxRef).forEach { ref ->
                assertTrue(ref.all { it == 0.toByte() })
            }
            assertArrayEquals(state, reopenedState)
            assertArrayEquals(outbox, reopenedOutbox)
            assertArrayEquals(inbox, reopenedInbox)
            assertFalse(reopened.journalDatabaseFile.exists())
            assertEquals(3, cipher.encryptCalls)
        } finally {
            listOf(
                state,
                outbox,
                inbox,
                reopenedState,
                reopenedOutbox,
                reopenedInbox,
            ).forEach { it.fill(0) }
        }
    }

    @Test fun competingOwnerRejectedWhileJournalKeyCallbackHeldThenSucceedsAfterRelease() = runBlocking {
        val store = wrapper()
        val first = ownerLock(store)
        val second = ownerLock(store)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val held = async(Dispatchers.IO) {
            first.withJournalKeys { _, _, _ ->
                entered.countDown()
                if (!release.await(5, TimeUnit.SECONDS)) {
                    error("timed out waiting to release journal key callback")
                }
                "first-result"
            }
        }
        try {
            assertTrue("journal key callback did not start", entered.await(5, TimeUnit.SECONDS))
            var secondCalled = false
            val failure = withTimeout(5_000) {
                async(Dispatchers.IO) {
                    expectOwnerLockFailure {
                        second.withJournalKeys { _, _, _ ->
                            secondCalled = true
                            "must-not-run"
                        }
                    }
                }.await()
            }
            assertEquals("pair state owner lock unavailable", failure.message)
            assertFalse(secondCalled)
        } finally {
            release.countDown()
        }
        assertEquals("first-result", withTimeout(5_000) { held.await() })
        var reacquiredCalled = false
        assertEquals(
            "reacquired-result",
            withTimeout(5_000) {
                second.withJournalKeys { _, _, _ ->
                    reacquiredCalled = true
                    "reacquired-result"
                }
            },
        )
        assertTrue(reacquiredCalled)
    }

    @Test fun existingJournalWithMissingKeyDomainFailsClosedWithoutRegenerationOrCallback() = runBlocking {
        val store = wrapper()
        val lock = ownerLock(store)
        withTimeout(5_000) { store.ensureProvisioned() }
        val keyRoot = File(dir, "keys")
        val keyNames = requireNotNull(keyRoot.list()).filterNot {
            it.startsWith(".") || it.endsWith(".tmp")
        }
        assertEquals(3, keyNames.size)
        val missingName = keyNames.sorted().first()
        val missingFile = File(keyRoot, missingName)
        assertTrue(missingFile.delete())
        val journal = store.journalDatabaseFile
        assertTrue(journal.parentFile.mkdirs() || journal.parentFile.isDirectory)
        val marker = "synthetic-existing-journal".encodeToByteArray()
        journal.writeBytes(marker)
        val intact = keyNames.filter { it != missingName }.associateWith { name ->
            File(keyRoot, name).readBytes()
        }
        try {
            val beforeEncrypt = cipher.encryptCalls
            var callbackCalled = false
            val failure = withTimeout(5_000) {
                expectOwnerLockFailure {
                    lock.withJournalKeys { _, _, _ ->
                        callbackCalled = true
                        "must-not-run"
                    }
                }
            }

            assertEquals("pair state owner lock unavailable", failure.message)
            assertFalse(callbackCalled)
            assertFalse(missingFile.exists())
            assertEquals(beforeEncrypt, cipher.encryptCalls)
            intact.forEach { (name, bytes) ->
                assertArrayEquals(bytes, File(keyRoot, name).readBytes())
            }
            assertArrayEquals(marker, journal.readBytes())
            assertEquals(
                "reacquired-result",
                withTimeout(5_000) { lock.withLock { "reacquired-result" } },
            )
        } finally {
            intact.values.forEach { it.fill(0) }
        }
    }

    @Test fun ownerLockHeldWhileLoadingKeysBeforeJournalKeyCallback() = runBlocking {
        val delegate = SyntheticJceCipher()
        val blockingCipher = BlockingEncryptSessionCipher(delegate)
        val store = PairStateWrappingKeyStore(
            root = File(dir, "keys"),
            journalRoot = File(dir, "journal"),
            server = server,
            account = account,
            device = device,
            peerAccount = peerAccount,
            peerDevice = peerDevice,
            room = room,
            group = group,
            cipher = blockingCipher,
        )
        val owner = ownerLock(store)
        val competitorCipher = SyntheticJceCipher()
        val competitorStore = PairStateWrappingKeyStore(
            root = File(dir, "keys"),
            journalRoot = File(dir, "journal"),
            server = server,
            account = account,
            device = device,
            peerAccount = peerAccount,
            peerDevice = peerDevice,
            room = room,
            group = group,
            cipher = competitorCipher,
        )
        val competitor = ownerLock(competitorStore)
        var ownerCallbackCalled = false
        var competitorCallbackCalled = false
        val held = async(Dispatchers.IO) {
            owner.withJournalKeys { _, _, _ ->
                ownerCallbackCalled = true
                "owner-result"
            }
        }
        try {
            assertTrue("key encryption did not start", blockingCipher.encryptStarted.await(5, TimeUnit.SECONDS))
            assertFalse(ownerCallbackCalled)
            val failure = withTimeout(5_000) {
                expectOwnerLockFailure {
                    competitor.withJournalKeys { _, _, _ ->
                        competitorCallbackCalled = true
                        "must-not-run"
                    }
                }
            }
            assertEquals("pair state owner lock unavailable", failure.message)
            assertFalse(competitorCallbackCalled)
            assertEquals(0, competitorCipher.encryptCalls)
            assertEquals(0, delegate.encryptCalls)
            assertFalse(ownerCallbackCalled)
        } finally {
            blockingCipher.release()
        }
        assertEquals("owner-result", withTimeout(5_000) { held.await() })
        assertTrue(ownerCallbackCalled)
        assertFalse(competitorCallbackCalled)
        assertEquals(3, delegate.encryptCalls)
        assertFalse(store.journalDatabaseFile.exists())
    }

    @Test fun cancellationDuringBlockedJournalKeyLoadingReleasesOwnerLock() = runBlocking {
        val delegate = SyntheticJceCipher()
        val blockingCipher = BlockingEncryptSessionCipher(delegate)
        val store = PairStateWrappingKeyStore(
            root = File(dir, "keys"),
            journalRoot = File(dir, "journal"),
            server = server,
            account = account,
            device = device,
            peerAccount = peerAccount,
            peerDevice = peerDevice,
            room = room,
            group = group,
            cipher = blockingCipher,
        )
        val lock = ownerLock(store)
        var callbackCalled = false
        val task = async(Dispatchers.IO) {
            lock.withJournalKeys { _, _, _ ->
                callbackCalled = true
                "must-not-deliver"
            }
        }
        try {
            assertTrue("key encryption did not start", blockingCipher.encryptStarted.await(5, TimeUnit.SECONDS))
        } finally {
            task.cancel()
            blockingCipher.release()
        }
        val outcome = withTimeout(5_000) {
            try {
                Result.success(task.await())
            } catch (e: CancellationException) {
                Result.failure(e)
            }
        }
        assertTrue(outcome.isFailure)
        assertTrue(outcome.exceptionOrNull() is CancellationException)
        assertFalse(callbackCalled)
        assertEquals(
            "reacquired-result",
            withTimeout(5_000) { lock.withLock { "reacquired-result" } },
        )
    }
}

private class BlockingEncryptSessionCipher(
    private val delegate: SessionCipher,
) : SessionCipher {
    val encryptStarted = CountDownLatch(1)
    private val releaseEncrypt = CountDownLatch(1)
    private val blockFirstEncrypt = AtomicBoolean(true)

    fun release() = releaseEncrypt.countDown()

    override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        if (blockFirstEncrypt.compareAndSet(true, false)) {
            encryptStarted.countDown()
            if (!releaseEncrypt.await(5, TimeUnit.SECONDS)) {
                error("timed out waiting to release key encryption")
            }
        }
        return delegate.encrypt(plaintext, associatedData)
    }

    override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray =
        delegate.decrypt(ciphertext, associatedData)

    override fun destroyKey() = delegate.destroyKey()
}
