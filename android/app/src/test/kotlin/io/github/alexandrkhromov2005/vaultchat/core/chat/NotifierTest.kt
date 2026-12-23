package io.github.alexandrkhromov2005.vaultchat.core.chat

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDao
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDatabase
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import java.util.Collections

@RunWith(SharedNativeRobolectricTestRunner::class)
class NotifierTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val bob = "00000000-0000-4000-8000-0000000000bb"
    private val server = FakeChatServer(me)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val foreground = MutableStateFlow(false)
    private val posted = Collections.synchronizedList(mutableListOf<List<RoomNotice>>())
    private val shown = Collections.synchronizedSet(mutableSetOf<String>())
    private val replaced = Collections.synchronizedList(mutableListOf<RoomNotice>())
    private val board = object : NoticeBoard {
        override fun post(account: String, notices: List<RoomNotice>) {
            posted += notices
            shown += notices.map { it.roomId }
        }

        override fun replace(account: String, notice: RoomNotice) {
            replaced += notice
            shown += notice.roomId
        }

        override fun shownRooms(): Set<String> = shown.toSet()

        override fun cancel(roomId: String) {
            shown -= roomId
        }
    }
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

    // Without its collector, which never runs in a cancelled scope: these tests
    // check explicitly, as the background sync does, and exactly when they mean to.
    private fun notifier() = Notifier(dao, me, foreground, board, "account", CoroutineScope(Dispatchers.Unconfined + SupervisorJob()).also { it.cancel() })

    // With its collector, as in a session.
    private fun collecting() = Notifier(dao, me, foreground, board, "account", scope)

    private fun texts() = posted.flatten().flatMap { notice -> notice.messages.map { it.text } }

    @Test
    fun newMessagesOfOthersAreShownOnceAndHistoryNever() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        server.post(room, sender = bob, text = "old")
        sync.syncNow()
        val notifier = notifier()
        // The history of the first load counts as read.
        notifier.check()
        assertEquals(emptyList<String>(), texts())

        server.post(room, sender = bob, text = "new")
        server.post(room, sender = me, text = "mine")
        sync.syncNow()
        notifier.check()
        notifier.check()
        assertEquals(listOf("new 2"), texts())
        assertEquals("bob", posted.single().single().messages.single().peerName)
    }

    @Test
    fun onScreenNothingIsShownAndNothingPopsUpLater() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        val notifier = notifier()
        foreground.value = true
        server.post(room, sender = bob, text = "seen")
        sync.syncNow()
        notifier.check()
        foreground.value = false
        notifier.check()
        assertEquals(emptyList<String>(), texts())
    }

    @Test
    fun aNoticeKeepsTheUnreadMessagesItReplaces() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        val notifier = notifier()
        server.post(room, sender = bob, text = "first")
        sync.syncNow()
        notifier.check()

        server.post(room, sender = bob, text = "second")
        sync.syncNow()
        notifier.check()

        // The same tag replaces the notification: the new one is all the shade holds.
        assertEquals(listOf("first 1", "second 2"), posted.last().single().messages.map { it.text })
        // Nothing new, nothing posted.
        notifier.check()
        assertEquals(2, posted.size)
    }

    @Test
    fun aNoticeHoldsTheLastFiveUnreadOfARoomAndNothingRead() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        val notifier = notifier()
        server.post(room, sender = bob, text = "read")
        sync.syncNow()
        sync.markRead(room)
        notifier.check()
        assertEquals(emptyList<String>(), texts())

        repeat(7) { server.post(room, sender = bob, text = "m") }
        server.post(room, sender = me, text = "mine")
        sync.syncNow()
        notifier.check()

        assertEquals(listOf("m 4", "m 5", "m 6", "m 7", "m 8"), posted.single().single().messages.map { it.text })
    }

    @Test
    fun aRoomWithManyNewMessagesAlertsOnce() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        val notifier = notifier()
        repeat(450) { server.post(room, sender = bob, text = "m") }
        sync.syncNow()

        repeat(3) { notifier.check() }

        assertEquals(1, posted.size)
        assertEquals("m 450", posted.single().single().messages.last().text)
    }

    @Test
    fun aMarkThatFailsAlertsNoMoreThanOnce() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        server.post(room, sender = bob, text = "new")
        sync.syncNow()
        val notifier = notifier()
        val writable = database.openHelper.writableDatabase
        writable.execSQL("CREATE TRIGGER no_mark BEFORE INSERT ON notified BEGIN SELECT RAISE(ABORT, 'disk full'); END")

        repeat(3) { runCatching { notifier.check() } }
        assertTrue("alerted ${posted.size} times while the mark kept failing", posted.size <= 1)

        // Once marks work again the message is shown, and only then for good.
        writable.execSQL("DROP TRIGGER no_mark")
        repeat(2) { notifier.check() }
        assertEquals(listOf("new 1"), texts())
    }

    private val carol = "00000000-0000-4000-8000-0000000000cc"

    private suspend fun unread(roomId: String) = dao.roomItem(me, roomId).first()!!.unread

    @Test
    fun theFirstMessageOfANewDialogNotifiesAndIsUnread() = runBlocking {
        server.addDialog(1, bob, "bob")
        sync.syncNow()

        val room = server.addDialog(2, carol, "carol")
        server.post(room, sender = carol, text = "hi")
        sync.syncNow()
        notifier().check()

        assertEquals(listOf("hi 1"), texts())
        assertEquals(1, unread(room))
        assertEquals("carol", posted.single().single().messages.single().peerName)
    }

    @Test
    fun theFirstDialogOfAnAccountWithoutRoomsNotifies() = runBlocking {
        // Nothing stored after the first sync, and the process has gone since.
        sync.syncNow()
        val restarted = ChatSync(dao, me, server.requests, scope, System::currentTimeMillis)

        val room = server.addDialog(1, carol, "carol")
        server.post(room, sender = carol, text = "hi")
        restarted.syncNow()
        notifier().check()

        assertEquals(listOf("hi 1"), texts())
        assertEquals(1, unread(room))
    }

    @Test
    fun aNewDialogThatFailedToLoadStaysNew() = runBlocking {
        sync.syncNow()
        val room = server.addDialog(1, carol, "carol")
        server.post(room, sender = carol, text = "hi")
        server.intercept = { if (it == "messages $room") 503 else null }
        sync.syncNow()

        server.intercept = { null }
        sync.syncNow()
        notifier().check()

        assertEquals(listOf("hi 1"), texts())
    }

    @Test
    fun theHistoryOfTheFirstLoadOfADeviceStaysSilent() = runBlocking {
        // More dialogs than one sync preloads: later syncs load the rest of the first listing.
        val rooms = (1..(ChatSync.Limits().preloadedRooms + 3)).map { n ->
            val peer = "00000000-0000-4000-8000-0000000001%02d".format(n)
            server.addDialog(n, peer, "peer $n").also { server.post(it, sender = peer, text = "old") }
        }
        repeat(3) { sync.syncNow() }
        notifier().check()

        assertEquals(emptyList<String>(), texts())
        rooms.forEach { assertEquals(0, unread(it)) }
    }

    @Test
    fun aChannelTheUserWasAddedToKeepsItsHistoryRead() = runBlocking {
        sync.syncNow()
        val room = server.addForeignChannel(1, bob)
        server.post(room, sender = bob, text = "before the user came")
        sync.syncNow()
        notifier().check()

        assertEquals(emptyList<String>(), texts())
        assertEquals(0, unread(room))

        server.post(room, sender = bob, text = "after")
        sync.syncNow()
        notifier().check()
        assertEquals(listOf("after 2"), texts())
    }

    @Test
    fun aFirstTimeSenderIsShownByName() = runBlocking {
        val room = server.addChannel(1)
        server.profiles[bob] = "bob"
        sync.syncNow()
        val profiles = CompletableDeferred<Unit>()
        server.beforeUser = { profiles.await() }
        collecting()

        server.post(room, sender = bob, text = "hi")
        sync.syncNow()
        // The change of the database has run through the collector by now.
        delay(500)
        assertEquals("posted before the sender's name was read", emptyList<String>(), texts())

        profiles.complete(Unit)
        withTimeout(5_000) { while (posted.isEmpty()) delay(10) }
        assertEquals("bob", posted.single().single().messages.single().senderName)
    }

    @Test
    fun aChangeOfTheDatabaseShowsANoticeWithoutACheck() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        collecting()

        server.post(room, sender = bob, text = "new")
        sync.syncNow()

        withTimeout(5_000) { while (posted.isEmpty()) delay(10) }
        assertEquals(listOf("new 1"), texts())
    }

    @Test
    fun whatArrivedOnScreenDoesNotPopUpOnLeavingIt() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        foreground.value = true
        collecting()

        server.post(room, sender = bob, text = "seen")
        sync.syncNow()
        withTimeout(5_000) { dao.noticeRoomsFlow(me).first { it.isEmpty() } }
        foreground.value = false
        delay(300)

        assertEquals(emptyList<String>(), texts())
    }

    @Test
    fun aNameThatCannotBeReadDoesNotHoldBackTheFinalCheck() = runBlocking {
        val room = server.addChannel(1)
        sync.syncNow()
        server.intercept = { if (it.startsWith("user")) 503 else null }

        server.post(room, sender = bob, text = "hi")
        sync.syncNow()
        notifier().check()

        assertEquals(listOf("hi 1"), texts())
        assertEquals(null, posted.single().single().messages.single().senderName)
    }

    @Test
    fun aRoomTheUserLeftLosesItsNotification() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        val other = server.addChannel(2)
        sync.syncNow()
        server.post(room, sender = bob, text = "new")
        server.post(other, sender = bob, text = "other")
        sync.syncNow()
        val notifier = notifier()
        notifier.check()
        assertEquals(setOf(room, other), shown.toSet())

        sync.forget(room)
        notifier.check()

        assertEquals(setOf(other), shown.toSet())
    }

    // ADR 0016: edits and deletions never alert. A notification that shows a
    // changed message shows it as it is now, and goes once nothing is left.
    @Test
    fun aNotificationFollowsEditsAndDeletionsOfWhatItShowsWithoutAlerting() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        val subscribed = CompletableDeferred<Unit>()
        val notifier = Notifier(dao, me, foreground, board, "account", scope, sync.changes.onSubscription { subscribed.complete(Unit) })
        withTimeout(5_000) { subscribed.await() }
        val first = server.post(room, sender = bob, text = "first")
        val second = server.post(room, sender = bob, text = "second")
        sync.syncNow()
        notifier.check()
        assertEquals(listOf("first 1", "second 2"), texts())

        sync.onEvent(server.change(room, first.messageId, null))
        withTimeout(5_000) { while (replaced.lastOrNull()?.messages?.map { it.text } != listOf("second 2")) delay(10) }
        sync.onEvent(server.change(room, second.messageId, "second, fixed"))
        withTimeout(5_000) { while (replaced.lastOrNull()?.messages?.map { it.text } != listOf("second, fixed")) delay(10) }
        sync.onEvent(server.change(room, second.messageId, null))
        withTimeout(5_000) { while (room in shown) delay(10) }

        assertEquals(1, posted.size)
    }

    @Test
    fun deletingAllMessagesOfANotificationCancelsItInsteadOfShowingOlderOnes() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        val subscribed = CompletableDeferred<Unit>()
        val notifier = Notifier(dao, me, foreground, board, "account", scope, sync.changes.onSubscription { subscribed.complete(Unit) })
        withTimeout(5_000) { subscribed.await() }
        repeat(7) { server.post(room, sender = bob, text = "m") }
        sync.syncNow()
        notifier.check()
        assertEquals(
            listOf("m 3", "m 4", "m 5", "m 6", "m 7"),
            posted.last().single().messages.map { it.text },
        )

        val ids = synchronized(server) { server.messages.getValue(room).takeLast(5).map { it.messageId } }
        for (id in ids) sync.onEvent(server.change(room, id, null))

        withTimeout(5_000) { while (room in shown) delay(10) }
        val replacements = synchronized(replaced) { replaced.toList() }
        assertTrue("older messages were filled into the notification", replacements.all { notice -> notice.messages.all { it.sequence >= 3 } })
        assertEquals(1, posted.size)
    }

    @Test
    fun aRecreatedNotifierCancelsAnUnknownWindowInsteadOfReplacingIt() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        server.post(room, sender = bob, text = "first")
        server.post(room, sender = bob, text = "second")
        sync.syncNow()
        notifier().check()
        assertEquals(setOf(room), shown.toSet())
        assertEquals(listOf("first 1", "second 2"), texts())

        // The process restarts while the system notification stays. The new
        // Notifier does not know which messages it showed, so it cancels it
        // rather than replacing it with what the database holds now.
        val recreated = notifier()
        recreated.refresh(room)

        assertEquals(emptySet<String>(), shown.toSet())
        assertEquals(emptyList<RoomNotice>(), replaced.toList())
        assertEquals(1, posted.size)
    }

    @Test
    fun aMessageDeletedBeforeItArrivesNeverAlerts() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        val gone = server.post(room, sender = bob, text = "regret")
        server.change(room, gone.messageId, null)
        sync.syncNow()

        notifier().check()

        assertEquals(emptyList<List<RoomNotice>>(), posted.toList())
    }

    @Test
    fun aReadRoomIsNotShown() = runBlocking {
        val room = server.addDialog(1, bob, "bob")
        sync.syncNow()
        server.post(room, sender = bob, text = "read")
        sync.syncNow()
        sync.markRead(room)
        notifier().check()
        assertEquals(emptyList<String>(), texts())
    }
}
