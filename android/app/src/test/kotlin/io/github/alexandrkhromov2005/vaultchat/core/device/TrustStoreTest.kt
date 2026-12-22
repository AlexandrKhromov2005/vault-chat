package io.github.alexandrkhromov2005.vaultchat.core.device

import java.nio.file.Files
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class TrustStoreTest {
    private val user = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val other = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val empty = DeviceTrustSnapshot(null, null)
    private val state = """{"user_id":"$user","version":1,"opaque":18446744073709551615}"""
    private val initial = DeviceTrustSnapshot(DeviceTrustAccepted(state, 1uL), null)
    private val pending = initial.copy(pending = DeviceTrustPending(
        DeviceTrustOperation.ADD, 1uL, 2uL, state.replace(":1,", ":2,"), "deadbeef", "c0ffee",
    ))

    @Test fun encryptedCasSurvivesRestartFailureAndRejectsSubstitution() = runBlocking {
        val dir = Files.createTempDirectory("vault-trust").toFile()
        try {
            val cipher = SyntheticJceCipher()
            fun open(subject: String = user) = TrustStore(dir, "https://vault.example", user, subject, cipher)
            val a = open()
            val results = List(8) { async { runCatching { open().compareAndWrite(empty, initial) } } }.awaitAll()
            assertEquals(1, results.count { it.getOrNull() == initial })
            assertEquals(7, results.count { it.exceptionOrNull() is DeviceTrustConflictException })
            a.compareAndWrite(initial, pending)
            assertEquals(pending, open().load())
            assertFalse(a.file.readBytes().decodeToString().contains(user))
            cipher.encryptFailure = java.io.IOException()
            assertTrue(runCatching { a.compareAndWrite(pending, initial) }.isFailure)
            assertEquals(pending, open().load())
            val b = open(other)
            a.file.copyTo(b.file)
            assertTrue(runCatching { b.load() }.exceptionOrNull() is DeviceTrustStorageException)
            a.file.writeBytes(a.file.readBytes().dropLast(1).toByteArray())
            assertTrue(runCatching { a.load() }.exceptionOrNull() is DeviceTrustStorageException)
            assertTrue(a.file.exists())
        } finally {
            dir.deleteRecursively()
        }
    }
}
