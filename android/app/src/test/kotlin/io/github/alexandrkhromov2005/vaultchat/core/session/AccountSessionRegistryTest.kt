package io.github.alexandrkhromov2005.vaultchat.core.session

import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class AccountSessionRegistryTest {
    private val a = StoredSession("https://a.example.org", "same-id", "alice", "token-a")
    private val b = StoredSession("https://b.example.org", "same-id", "alice", "token-b")

    private class Mem(var value: StoredSession? = null) : SessionStore {
        override suspend fun load() = value
        override suspend fun save(session: StoredSession) { value = session }
        override suspend fun clear() { value = null }
    }
    private class Index(var value: AccountSessionIndex? = null) : AccountIndexStore {
        var fail = false
        var failAfter = false
        override suspend fun load() = value
        override suspend fun save(index: AccountSessionIndex) { if (fail) throw IOException("index write failed"); value = index; if (failAfter) throw IOException("response lost") }
    }
    private val files = mutableMapOf<ServerAccountScope, Mem>()
    private val index = Index()
    private fun registry() = AccountSessionRegistry(index, { scope -> ScopedSessionStore(scope, files.getOrPut(scope) { Mem() }) }, false)
    private fun ref(x: StoredSession) = ServerAccountReference(x.server, x.userId)

    @Test
    fun selectBackPreservesSeparateTokensAndOldBindingCannotRetarget() = runTest {
        val registry = registry()
        val first = registry.saveAndSelect(a)
        registry.saveAndSelect(b)
        assertEquals(b, registry.restoreSelected()!!.stored)
        first.store.save(a.copy(refreshToken = "rotated-a"))
        assertEquals(b, registry.restoreSelected()!!.stored)
        assertEquals("rotated-a", registry.select(ref(a))!!.stored.refreshToken)
        registry.deactivate()
        assertNull(registry.restoreSelected())
        assertEquals(2, registry.accounts().size)
        assertEquals(b, registry.select(ref(b))!!.stored)
    }

    @Test
    fun failedSelectionAndMissingTargetDoNotChangeActivePointer() = runTest {
        val registry = registry()
        val first = registry.saveAndSelect(a)
        registry.saveAndSelect(b)
        index.fail = true
        try { registry.select(ref(a)); fail("selection succeeded") } catch (_: IOException) { }
        assertEquals(b, registry.restoreSelected()!!.stored)
        index.fail = false
        first.store.clear()
        assertNull(registry.select(ref(a)))
        assertEquals(b, registry.restoreSelected()!!.stored)
    }

    @Test
    fun reconcilesWrittenIndexEvenIfSaveReportsFailure() = runTest {
        val registry = registry()
        registry.saveAndSelect(a)
        registry.saveAndSelect(b)
        index.failAfter = true
        assertEquals(a, registry.select(ref(a))!!.stored)
        assertEquals(a, registry.restoreSelected()!!.stored)
    }

    @Test
    fun failedNewLoginToInactiveAccountRestoresOldTokenWhenOldIndexConfirmed() = runTest {
        val registry = registry()
        registry.saveAndSelect(a)
        registry.saveAndSelect(b)
        index.fail = true
        try { registry.saveAndSelect(a.copy(refreshToken = "replacement")); fail("saved") }
        catch (_: IOException) { }
        assertEquals(b, registry.restoreSelected()!!.stored)
        index.fail = false
        assertEquals(a, registry.select(ref(a))!!.stored)
    }

    @Test
    fun migrationDoesNotClearLegacyUntilIndexCommitted() = runTest {
        val legacy = Mem(a)
        val registry = registry()
        index.fail = true
        try { registry.migrateLegacy(legacy); fail("migration succeeded") } catch (_: IOException) { }
        assertEquals(a, legacy.value)
        assertNull(index.value)
        index.fail = false
        assertEquals(a, registry.migrateLegacy(legacy)!!.stored)
        assertNull(legacy.value)
        legacy.value = b
        assertEquals(a, registry.migrateLegacy(legacy)!!.stored)
        assertEquals(b, legacy.value) // already migrated; never touch a stray legacy file
    }

    @Test
    fun forgetOneDoesNotClearOtherAccount() = runTest {
        val registry = registry()
        val first = registry.saveAndSelect(a)
        registry.saveAndSelect(b)
        registry.forget(ref(a))
        assertNull(first.store.load())
        assertEquals(b, registry.restoreSelected()!!.stored)
        assertEquals(listOf(ref(b)), registry.accounts())
    }
}
