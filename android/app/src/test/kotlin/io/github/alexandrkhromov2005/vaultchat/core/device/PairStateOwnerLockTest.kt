package io.github.alexandrkhromov2005.vaultchat.core.device

import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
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
}
