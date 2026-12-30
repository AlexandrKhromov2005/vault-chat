package io.github.alexandrkhromov2005.vaultchat.core.session

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.StandardTestDispatcher
import java.io.File
import java.nio.file.Files
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.*
import org.junit.Test

class ScopedSessionStoreTest {
    private val a = ServerAddress.parse("https://a.example.org", false)
    private val b = ServerAddress.parse("https://b.example.org", false)
    private val aliceA = ServerAccountScope.of(a, "alice")
    private val aliceB = ServerAccountScope.of(b, "alice")
    private val bobA = ServerAccountScope.of(a, "bob")

    @Test
    fun sameAccountIdOnDifferentOriginAndDifferentAccountOnSameOriginAreSeparate() {
        val scopes = listOf(aliceA, aliceB, bobA)
        assertEquals(3, scopes.map { it.fileName }.toSet().size)
        assertEquals(3, scopes.map { it.keyAlias }.toSet().size)
        assertEquals(3, scopes.map { it.associatedData().decodeToString() }.toSet().size)
        assertEquals(aliceA.fileName, ServerAccountScope.of(ServerAddress.parse("A.EXAMPLE.ORG:443/", false), "alice").fileName)
        assertThrows(IllegalArgumentException::class.java) { ServerAccountScope.of(a, "alice\u0000other") }
    }

    @Test
    fun rejectsCrossOriginAndCrossAccountSaveBeforeTouchingDelegate() = runTest {
        val delegate = Memory()
        val store = ScopedSessionStore(aliceA, delegate)
        val own = StoredSession(a.toString(), "alice", "alice", "own-token")
        store.save(own)
        for (invalid in listOf(own.copy(server = b.toString()), own.copy(userId = "bob"))) {
            try {
                store.save(invalid)
                fail("cross-scope save accepted")
            } catch (_: IllegalArgumentException) { }
        }
        assertEquals(own, store.load())
        assertEquals(1, delegate.saves)
    }

    @Test
    fun failsClosedOnUnexpectedDelegateAndDoesNotTouchOtherScope() = runTest {
        val misplaced = StoredSession(b.toString(), "alice", "alice", "other-token")
        val one = Memory(misplaced)
        val other = Memory(misplaced)
        val aStore = ScopedSessionStore(aliceA, one)
        val bStore = ScopedSessionStore(aliceB, other)
        try {
            aStore.load()
            fail("cross-scope load accepted")
        } catch (_: UnreadableSessionException) { }
        aStore.clear()
        assertNull(one.stored)
        assertEquals(misplaced, bStore.load())
        assertEquals(0, other.clears)
    }

    @Test
    fun encryptedFilesCannotBeSwappedEvenWithTheSameTestKey() = runTest {
        val directory = Files.createTempDirectory("scoped-sessions").toFile()
        try {
            val aliases = mutableListOf<String>()
            // Deliberately use the same test key to test AAD binding independently of alias separation.
            val factory: (String) -> SessionCipher = { alias -> aliases += alias; TestCipher() }
            val dispatcher = StandardTestDispatcher(testScheduler)
            val aStore = ScopedSessionStore.encrypted(directory, aliceA, factory, dispatcher)
            val bStore = ScopedSessionStore.encrypted(directory, aliceB, factory, dispatcher)
            val first = StoredSession(a.toString(), "alice", "alice", "first")
            val second = StoredSession(b.toString(), "alice", "alice", "second")
            aStore.save(first)
            bStore.save(second)
            assertEquals(listOf(aliceA.keyAlias, aliceB.keyAlias), aliases)
            assertEquals(second, bStore.load())
            File(directory, aliceA.fileName).copyTo(File(directory, aliceB.fileName), overwrite = true)
            assertNull(bStore.load())
            assertEquals(first, aStore.load())
            assertTrue(File(directory, aliceA.fileName).exists())
        } finally {
            directory.deleteRecursively()
        }
    }

    private class TestCipher : SessionCipher {
        private val key = SecretKeySpec(ByteArray(32) { 7 }, "AES")
        override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(associatedData)
            return cipher.iv + cipher.doFinal(plaintext)
        }
        override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, ciphertext.copyOfRange(0, 12)))
            cipher.updateAAD(associatedData)
            return cipher.doFinal(ciphertext, 12, ciphertext.size - 12)
        }
        override fun destroyKey() = Unit
    }

    private class Memory(var stored: StoredSession? = null) : SessionStore {
        var saves = 0
        var clears = 0
        override suspend fun load() = stored
        override suspend fun save(session: StoredSession) { saves++; stored = session }
        override suspend fun clear() { clears++; stored = null }
    }
}
