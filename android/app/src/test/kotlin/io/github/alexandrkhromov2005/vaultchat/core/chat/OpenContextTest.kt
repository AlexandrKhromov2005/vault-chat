package io.github.alexandrkhromov2005.vaultchat.core.chat

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDao
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner

@RunWith(SharedNativeRobolectricTestRunner::class)
class OpenContextTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val bob = "00000000-0000-4000-8000-0000000000bb"
    private val server = FakeChatServer(me)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var database: ChatDatabase
    private lateinit var dao: ChatDao

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        dao = database.dao()
        server.profiles[bob] = "bob"
    }

    @After
    fun tearDown() {
        scope.cancel()
        database.close()
    }

    private fun sync() = ChatSync(dao, me, server.requests, scope, System::currentTimeMillis)

    @Test
    fun openContextReadsAfterTargetAndOlderHistoryUsesTargetCursor() = runBlocking {
        val room = server.addChannel(1, name = "context")
        for (n in 1..8) server.store(room, bob, server.id(4, n), "text $n")
        val sync = sync()
        sync.syncNow()
        val before = server.calls().size

        assertTrue(sync.openContext(room, target = 3))

        val calls = server.calls().drop(before)
        assertTrue("context request missing: $calls", calls.contains("messages $room cursor=null after=2"))
        assertEquals(listOf(3L, 4L, 5L, 6L, 7L, 8L), dao.storedMessages(room).map { it.sequence })
        val block = dao.timeline(room)!!
        assertEquals(3L, block.oldest)
        assertEquals(8L, block.newest)

        assertTrue(sync.loadOlder(room))
        assertTrue(server.calls().contains("messages $room cursor=3 after=null"))
        assertEquals((1L..8L).toList(), dao.storedMessages(room).map { it.sequence })
        assertEquals(1L, dao.timeline(room)!!.oldest)
    }

    @Test
    fun contextAtOneHasNoOlderRequest() = runBlocking {
        val room = server.addChannel(1, name = "context")
        for (n in 1..3) server.store(room, bob, server.id(4, n), "text $n")
        val sync = sync()
        sync.syncNow()
        val before = server.calls().size

        assertTrue(sync.openContext(room, target = 1))
        assertTrue(server.calls().drop(before).contains("messages $room cursor=null after=0"))
        assertTrue(sync.loadOlder(room))
        assertTrue(server.calls().none { it == "messages $room cursor=1 after=null" })
        assertFalse(dao.timeline(room)!!.hasOlder)
    }
}
