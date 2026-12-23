package io.github.alexandrkhromov2005.vaultchat.core.chat

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDao
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDatabase
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner

/** Edits and deletion of stored messages (ADR 0016, docs/android/sync.md). */
@RunWith(SharedNativeRobolectricTestRunner::class)
class ChatSyncEditsTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val peer = "00000000-0000-4000-8000-0000000000bb"
    private val owner = "00000000-0000-4000-8000-0000000000cc"
    private val server = FakeChatServer(me)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var database: ChatDatabase
    private lateinit var dao: ChatDao
    private lateinit var sync: ChatSync

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        dao = database.dao()
        sync = ChatSync(dao, me, server.requests, scope, System::currentTimeMillis)
    }

    @After
    fun tearDown() {
        scope.cancel()
        database.close()
    }

    private suspend fun eventually(condition: suspend () -> Boolean) {
        withTimeout(5_000) { while (!condition()) delay(10) }
    }

    private suspend fun stored(roomId: String, sequence: Long): MessageEntity = dao.storedMessages(roomId).single { it.sequence == sequence }

    /** A channel of the user with [senders]' messages, loaded on this device. */
    private suspend fun loadedChannel(vararg senders: String): String {
        val room = server.addChannel(1)
        senders.forEach { server.post(room, sender = it) }
        assertNull(sync.syncNow())
        return room
    }

    private fun serverMessage(roomId: String, sequence: Int) = synchronized(server) { server.messages.getValue(roomId)[sequence - 1] }

    /** Waits until every event queued so far has been applied: events apply in order. */
    private suspend fun settled(roomId: String, sequence: Long) {
        val marker = server.react(roomId, serverMessage(roomId, sequence.toInt()).messageId, peer, "party", reacted = true)!!
        sync.onEvent(marker)
        eventually { stored(roomId, sequence).reactionsVersion == marker.version }
    }

    @Test
    fun anEditStartsFromTheStoredRevisionAndItsAnswerIsStored() = runBlocking {
        val room = loadedChannel(me)
        val message = stored(room, 1)

        val answer = sync.editMessage(room, message.messageId, "fixed", message.revision)

        assertEquals("fixed", answer?.text)
        assertEquals("fixed", stored(room, 1).text)
        assertEquals(1L, stored(room, 1).revision)
        assertNotNull(stored(room, 1).editedAt)
        assertEquals(listOf("edit $room ${message.messageId} 0"), server.calls().filter { it.startsWith("edit") })
    }

    @Test
    fun aDeletionLeavesATombstoneWithoutReactions() = runBlocking {
        val room = server.addChannel(1)
        val posted = server.post(room, sender = me)
        server.react(room, posted.messageId, peer, "heart", reacted = true)
        assertNull(sync.syncNow())
        assertEquals("heart:1:0", stored(room, 1).reactions)

        val answer = sync.deleteMessage(room, posted.messageId)

        assertTrue(answer!!.deleted)
        val tombstone = stored(room, 1)
        assertTrue(tombstone.deleted)
        assertEquals("", tombstone.text)
        assertEquals("", tombstone.reactions)
    }

    @Test
    fun theOwnerOfAChannelDeletesAnotherMembersMessageAndOthersCannot() = runBlocking {
        val own = loadedChannel(peer)
        sync.deleteMessage(own, stored(own, 1).messageId)
        assertTrue(stored(own, 1).deleted)

        val foreign = server.addForeignChannel(2, owner)
        server.join(foreign, peer)
        server.post(foreign, sender = peer)
        assertNull(sync.syncNow())
        val failure = runCatching { sync.deleteMessage(foreign, stored(foreign, 1).messageId) }.exceptionOrNull()

        assertEquals(403, (failure as? ApiException)?.status)
        assertEquals("text 1", stored(foreign, 1).text)
    }

    /** 409 conflict: another device changed the message; its text is not overwritten. */
    @Test
    fun anEditFromAnOutdatedRevisionKeepsTheOtherTextAndTheMessageIsReadAgain() = runBlocking {
        val room = loadedChannel(me)
        val message = stored(room, 1)
        // The other device's edit; its event did not reach this one.
        server.change(room, message.messageId, "theirs")

        val failure = runCatching { sync.editMessage(room, message.messageId, "mine", message.revision) }.exceptionOrNull()
        assertEquals(409, (failure as? ApiException)?.status)
        assertEquals("conflict", (failure as? ApiException)?.code)
        assertEquals("theirs", serverMessage(room, 1).text)

        val reread = sync.rereadMessage(room, 1, message.messageId)
        assertEquals("theirs", reread?.text)
        assertEquals(1L, stored(room, 1).revision)
        assertEquals("theirs", stored(room, 1).text)
        assertTrue(server.calls().last().contains("after=0"))
    }

    @Test
    fun aRoomThatAnswers404IsDeleted() = runBlocking {
        val room = loadedChannel(me)
        val message = stored(room, 1)
        server.removeRoom(room)

        assertNull(sync.editMessage(room, message.messageId, "fixed", 0))
        assertTrue(server.calls().any { it.startsWith("edit $room") })
        assertNull(dao.room(room))
    }

    @Test
    fun anUpdateEventAppliesOnlyWithANewerRevision() = runBlocking {
        val room = loadedChannel(peer, peer)
        val id = stored(room, 1).messageId
        val first = server.change(room, id, "one")
        val second = server.change(room, id, "two")

        sync.onEvent(second)
        eventually { stored(room, 1).text == "two" }
        sync.onEvent(first)
        sync.onEvent(second.copy(message = second.message.copy(text = "same revision")))
        settled(room, 2)

        assertEquals("two", stored(room, 1).text)
        assertEquals(2L, stored(room, 1).revision)
    }

    /** A reaction committed before the deletion may arrive after it. */
    @Test
    fun aReactionEventAfterTheDeletionDoesNotRestoreReactions() = runBlocking {
        val room = loadedChannel(peer, peer)
        val id = stored(room, 1).messageId
        val reaction = server.react(room, id, peer, "fire", reacted = true)!!
        val deletion = server.change(room, id, null)

        sync.onEvent(deletion)
        sync.onEvent(reaction)
        settled(room, 2)

        assertTrue(stored(room, 1).deleted)
        assertEquals("", stored(room, 1).reactions)
    }

    @Test
    fun anUpdateForAMessageOfAPageInFlightIsAppliedOnceThePageIsStored() = runBlocking {
        val room = loadedChannel(peer)
        val second = server.post(room, sender = peer)
        val read = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        server.afterMessagePage = { if (it == room) { read.complete(Unit); release.await() } }

        val opening = scope.launch { sync.openRoom(room) }
        read.await()
        // The catch-up page has message 2 as sent; the event comes first.
        sync.onEvent(server.change(room, second.messageId, "fixed"))
        settled(room, 1)
        release.complete(Unit)
        opening.join()

        eventually { stored(room, 2).text == "fixed" }
    }

    @Test
    fun anAnswerOlderThanAnEventAppliedMeanwhileDoesNotUndoIt() = runBlocking {
        val room = loadedChannel(me, peer)
        val id = stored(room, 1).messageId
        val answered = CompletableDeferred<Unit>()
        server.beforeChangeAnswer = { answered.await() }

        val editing = scope.launch { sync.editMessage(room, id, "mine", 0) }
        eventually { serverMessage(room, 1).revision == 1L }
        // The user's own event, then another device's later edit, before the answer.
        sync.onEvent(Frame.MessageUpdated(room, serverMessage(room, 1)))
        sync.onEvent(server.change(room, id, "later"))
        eventually { stored(room, 1).revision == 2L }
        answered.complete(Unit)
        editing.join()

        assertEquals("later", stored(room, 1).text)
    }

    @Test
    fun theLatestPageRefreshBringsChangesThatNoEventBrought() = runBlocking {
        val room = loadedChannel(peer, peer, peer)
        server.change(room, serverMessage(room, 1).messageId, "fixed")
        server.change(room, serverMessage(room, 3).messageId, null)

        sync.refreshReactions(room)

        assertEquals("fixed", stored(room, 1).text)
        assertTrue(stored(room, 3).deleted)
        assertEquals(listOf(1L, 2L, 3L), dao.storedMessages(room).map { it.sequence })
    }

    @Test
    fun changesOfStoredMessagesByEventsAreAnnounced() = runBlocking {
        val room = loadedChannel(peer)
        val announced = CompletableDeferred<String>()
        val subscribed = CompletableDeferred<Unit>()
        val listening = scope.launch { announced.complete(sync.changes.onSubscription { subscribed.complete(Unit) }.first()) }
        subscribed.await()

        sync.onEvent(server.change(room, stored(room, 1).messageId, null))

        assertEquals(room, withTimeout(5_000) { announced.await() })
        listening.cancel()
    }
}
