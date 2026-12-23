package io.github.alexandrkhromov2005.vaultchat.core.chat

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageEditor.Notice
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDao
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDatabase
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import java.io.IOException
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean

/** Editing in the composer and deleting from the menu (docs/android/sync.md, "Edits and deletion"). */
@RunWith(SharedNativeRobolectricTestRunner::class)
class MessageEditorTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val peer = "00000000-0000-4000-8000-0000000000bb"
    private val server = FakeChatServer(me)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var database: ChatDatabase
    private lateinit var dao: ChatDao
    private lateinit var sync: ChatSync
    private lateinit var room: String

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), ChatDatabase::class.java).build()
        dao = database.dao()
        sync = ChatSync(dao, me, server.requests, scope, System::currentTimeMillis)
        room = server.addChannel(1)
        server.post(room, sender = me, text = "mine")
        server.post(room, sender = peer, text = "theirs")
        runBlocking { assertNull(sync.syncNow()) }
    }

    @After
    fun tearDown() {
        scope.cancel()
        database.close()
    }

    private fun editor() = MessageEditor(scope, room, sync) { dao.messageFlow(room, it) }

    private suspend fun eventually(condition: suspend () -> Boolean) {
        withTimeout(5_000) { while (!condition()) delay(10) }
    }

    private suspend fun stored(sequence: Long): MessageEntity = dao.storedMessages(room).single { it.sequence == sequence }

    private fun onServer(sequence: Int) = synchronized(server) { server.messages.getValue(room)[sequence - 1] }

    private suspend fun listen(editor: MessageEditor): List<Notice> {
        val notices = Collections.synchronizedList(mutableListOf<Notice>())
        val subscribed = CompletableDeferred<Unit>()
        scope.launch { editor.notices.onSubscription { subscribed.complete(Unit) }.collect { notices += it } }
        subscribed.await()
        return notices
    }

    // Notices reach the list on another thread: waits for as many as expected.
    private suspend fun assertNotices(expected: List<Notice>, notices: List<Notice>) {
        withTimeoutOrNull(5_000) { while (notices.size < expected.size) delay(10) }
        assertEquals(expected, synchronized(notices) { notices.toList() })
    }

    private suspend fun MessageEditor.saved(text: String): Boolean {
        val done = CompletableDeferred<Boolean>()
        save(text) { done.complete(it) }
        return withTimeout(5_000) { done.await() }
    }

    private fun edits() = server.calls().filter { it.startsWith("edit ") }

    @Test
    fun editingStartsFromTheStoredMessageAndASaveEndsIt() = runBlocking {
        val editor = editor()
        val message = stored(1)

        editor.start(message)
        assertEquals(MessageEditor.Editing(message.messageId, 1, revision = 0, current = "mine 1", hasFiles = false), editor.editing.value)

        assertTrue(editor.saved("fixed"))
        assertNull(editor.editing.value)
        assertEquals("fixed", onServer(1).text)
        assertEquals("fixed", stored(1).text)
    }

    @Test
    fun reopeningTheSameEditorKeepsItsCapturedRevisionAndText() = runBlocking {
        val editor = editor()
        val original = stored(1)
        editor.start(original)
        sync.onEvent(server.change(room, original.messageId, "from another device"))
        eventually { stored(1).revision == 1L && editor.editing.value?.current == "from another device" }

        // Selecting Edit on the same message again must not recapture the
        // revision from the list's newer copy or fall back to an older snapshot.
        editor.start(original)
        editor.start(stored(1))
        val editing = editor.editing.value!!
        assertEquals(original.messageId, editing.messageId)
        assertEquals(0L, editing.revision)
        assertEquals("from another device", editing.current)
    }

    @Test
    fun unchangedTextEndsEditingWithoutARequest() = runBlocking {
        val editor = editor()
        editor.start(stored(1))
        assertTrue(editor.editing.value != null)

        assertTrue(editor.saved("mine 1"))

        assertNull(editor.editing.value)
        assertEquals(emptyList<String>(), edits())
    }

    @Test
    fun aFailureKeepsEditingSoThatTheTextIsNotLost() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        editor.start(stored(1))
        server.intercept = { if (it == "edit $room") 503 else null }

        assertFalse(editor.saved("fixed"))
        assertNotices(listOf(Notice.FAILED), notices)
        assertEquals(0L, editor.editing.value?.revision)
        assertEquals(false, editor.editing.value?.saving)

        // The answer of an applied edit is lost; the same text again is a repeat.
        server.intercept = { null }
        server.beforeChangeAnswer = { throw IOException("connection reset") }
        assertFalse(editor.saved("fixed"))
        server.beforeChangeAnswer = {}
        assertTrue(editor.saved("fixed"))
        assertEquals("fixed", stored(1).text)
        assertEquals(1L, onServer(1).revision)
    }

    /** 409 conflict: the other device's text stays until the user saves again, knowingly. */
    @Test
    fun aConflictKeepsBothTextsAndTheNextSaveStartsFromTheOtherEdit() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        val message = stored(1)
        editor.start(message)
        server.change(room, message.messageId, "from another device")

        assertFalse(editor.saved("from this device"))

        assertNotices(listOf(Notice.CONFLICT), notices)
        assertEquals("from another device", onServer(1).text)
        assertEquals("from another device", stored(1).text)
        val editing = editor.editing.value!!
        assertEquals(1L, editing.revision)
        assertEquals("from another device", editing.current)

        assertTrue(editor.saved("from this device"))
        assertEquals("from this device", onServer(1).text)
    }

    @Test
    fun aMessageDeletedMeanwhileCannotBeSaved() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        val message = stored(1)
        editor.start(message)
        server.change(room, message.messageId, null)

        assertFalse(editor.saved("too late"))

        assertNotices(listOf(Notice.DELETED), notices)
        assertEquals(true, editor.editing.value?.deleted)
        assertTrue(stored(1).deleted)
        assertFalse(editor.saved("too late"))
        assertEquals(1, edits().size)
    }

    @Test
    fun aDeletionThatArrivesWhileEditingIsShown() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        val message = stored(1)
        editor.start(message)

        sync.onEvent(server.change(room, message.messageId, null))

        eventually { editor.editing.value?.deleted == true }
        eventually { notices == listOf(Notice.DELETED) }
    }

    @Test
    fun aClosedEditWindowIsReported() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        editor.start(stored(1))
        server.advance(49L * 60 * 60)

        assertFalse(editor.saved("late"))

        assertNotices(listOf(Notice.EXPIRED), notices)
        assertEquals(false, editor.editing.value?.deleted)
        assertEquals("mine 1", onServer(1).text)
    }

    @Test
    fun anotherMembersMessageIsRefused() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        editor.start(stored(2))

        assertFalse(editor.saved("not mine"))

        assertNotices(listOf(Notice.FORBIDDEN), notices)
        assertEquals("theirs 2", onServer(2).text)
    }

    @Test
    fun deletingTheMessageBeingEditedEndsEditing() = runBlocking {
        val editor = editor()
        val message = stored(1)
        editor.start(message)

        editor.delete(message)

        eventually { stored(1).deleted }
        eventually { editor.editing.value == null }
        assertTrue(onServer(1).deletedAt != null)
    }

    @Test
    fun aRefusedOrFailedDeletionIsReported() = runBlocking {
        val foreign = server.addForeignChannel(2, "00000000-0000-4000-8000-0000000000cc")
        server.join(foreign, peer)
        server.post(foreign, sender = peer)
        assertNull(sync.syncNow())
        val other = MessageEditor(scope, foreign, sync) { dao.messageFlow(foreign, it) }
        val refused = listen(other)

        other.delete(dao.storedMessages(foreign).single())
        eventually { refused == listOf(Notice.DELETE_FORBIDDEN) }

        val editor = editor()
        val failed = listen(editor)
        server.intercept = { if (it == "delete $room") 503 else null }
        editor.delete(stored(1))
        eventually { failed == listOf(Notice.DELETE_FAILED) }
        assertFalse(stored(1).deleted)
    }

    /**
     * Back and the banner's close button ask to cancel while a save is under
     * way. Editing stays until the answer: a failure then says the text stayed
     * in the field, and it did.
     */
    @Test
    fun cancellingWaitsForASaveUnderWaySoThatItsTextIsNotLost() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        editor.start(stored(1))
        val release = CompletableDeferred<Unit>()
        // The edit reaches the server; its answer is lost after the user tried to give up.
        server.beforeChangeAnswer = {
            release.await()
            throw IOException("connection reset")
        }
        val done = CompletableDeferred<Boolean>()
        editor.save("fixed") { done.complete(it) }
        eventually { onServer(1).revision == 1L }

        editor.cancel()
        assertEquals("editing ended while its save was under way", true, editor.editing.value?.saving)
        release.complete(Unit)
        assertFalse(withTimeout(5_000) { done.await() })

        eventually { notices.isNotEmpty() }
        assertEquals(listOf(Notice.FAILED), notices)
        assertEquals(false, editor.editing.value?.saving)
    }

    /**
     * "Изменить" again during a save, such as after the screen turned and the
     * composer forgot it was saving, must not start a second save of the
     * same revision that the server refuses as a conflict.
     */
    @Test
    fun editingDoesNotStartAgainWhileASaveIsUnderWay() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        val message = stored(1)
        editor.start(message)
        val release = CompletableDeferred<Unit>()
        server.beforeChangeAnswer = { release.await() }
        val done = CompletableDeferred<Boolean>()
        editor.save("fixed") { done.complete(it) }
        eventually { onServer(1).revision == 1L }

        editor.start(stored(1))
        editor.start(stored(2))
        assertEquals(message.messageId, editor.editing.value?.messageId)
        assertEquals(true, editor.editing.value?.saving)
        assertFalse(editor.saved("fixed again"))
        release.complete(Unit)

        assertTrue(withTimeout(5_000) { done.await() })
        assertNull(editor.editing.value)
        assertEquals(1, edits().size)
        assertEquals("fixed", onServer(1).text)
        assertEquals(emptyList<Notice>(), notices)
    }

    /** Deleting the message ends its editing; a save that fails afterwards has no text to keep. */
    @Test
    fun aSaveThatFailsAfterTheMessageWasDeletedHereSaysNothing() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        val message = stored(1)
        editor.start(message)
        val release = CompletableDeferred<Unit>()
        val held = AtomicBoolean(true)
        // Only the edit's answer is held back and then lost.
        server.beforeChangeAnswer = {
            if (held.getAndSet(false)) {
                release.await()
                throw IOException("connection reset")
            }
        }
        val done = CompletableDeferred<Boolean>()
        editor.save("fixed") { done.complete(it) }
        eventually { onServer(1).revision == 1L }

        editor.delete(message)
        eventually { editor.editing.value == null }
        release.complete(Unit)
        assertFalse(withTimeout(5_000) { done.await() })

        // A refused edit of another message comes after any notice of this one.
        editor.start(stored(2))
        assertFalse(editor.saved("not mine"))
        eventually { Notice.FORBIDDEN in notices }
        assertEquals(listOf(Notice.FORBIDDEN), notices)
    }

    @Test
    fun aDeleteTimedOutByTheServerIsCheckedBeforeItIsReported() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        val message = stored(1)
        editor.start(message)
        server.intercept = { call ->
            if (call == "delete $room") {
                server.change(room, message.messageId, null)
                408
            } else {
                null
            }
        }

        editor.delete(message)

        eventually { stored(1).deleted }
        eventually { editor.editing.value == null }
        assertEquals(emptyList<Notice>(), notices)
        assertTrue(server.calls().any { it.startsWith("messages $room ") && it.contains("after=") })
    }

    /**
     * The server deletes the message and its answer is lost. The message is
     * read again before the deletion is reported as failed, so the user is
     * not told it failed and then that the message was deleted.
     */
    @Test
    fun aDeletionWhoseAnswerWasLostIsCheckedBeforeItIsReported() = runBlocking {
        val editor = editor()
        val notices = listen(editor)
        val message = stored(1)
        editor.start(message)
        val lost = AtomicBoolean(true)
        server.beforeChangeAnswer = { if (lost.getAndSet(false)) throw IOException("connection reset") }

        editor.delete(message)
        eventually { editor.editing.value == null || notices.isNotEmpty() }
        // The deletion's event arrives as it does for every member.
        sync.onEvent(Frame.MessageUpdated(room, onServer(1)))
        eventually { stored(1).deleted }
        eventually { editor.editing.value?.deleted != false }
        assertNull("the deletion took place, so editing ends as if its answer had come", editor.editing.value)

        // A refused edit of another message comes after any notice of this one.
        editor.start(stored(2))
        assertFalse(editor.saved("not mine"))
        eventually { Notice.FORBIDDEN in notices }
        assertEquals(listOf(Notice.FORBIDDEN), notices)
    }

    /**
     * Leaving the conversation, by Back during a save too, clears its
     * ViewModel and cancels the save with that scope. Nothing is reported,
     * on that screen or another, and the server's outcome arrives like any
     * other change, by its event or the next page.
     */
    @Test
    fun aSaveCancelledWithItsScreenSaysNothing() = runBlocking {
        val screen = CoroutineScope(SupervisorJob(scope.coroutineContext[Job]) + Dispatchers.Default)
        val editor = MessageEditor(screen, room, sync) { dao.messageFlow(room, it) }
        val notices = listen(editor)
        editor.start(stored(1))
        server.beforeChangeAnswer = { awaitCancellation() }
        val done = CompletableDeferred<Boolean>()
        editor.save("fixed") { done.complete(it) }
        eventually { onServer(1).revision == 1L }

        screen.coroutineContext[Job]!!.cancelAndJoin()
        // The edit took place on the server; its event brings it here.
        sync.onEvent(Frame.MessageUpdated(room, onServer(1)))
        eventually { stored(1).text == "fixed" }

        withTimeoutOrNull(200) { while (notices.isEmpty()) delay(10) }
        assertEquals(emptyList<Notice>(), notices)
        assertFalse(done.isCompleted)
    }
}
