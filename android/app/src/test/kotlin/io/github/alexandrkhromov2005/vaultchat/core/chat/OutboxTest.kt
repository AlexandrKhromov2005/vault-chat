package io.github.alexandrkhromov2005.vaultchat.core.chat

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDao
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.ChatDatabase
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.OutgoingEntity
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import java.io.IOException
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

@RunWith(SharedNativeRobolectricTestRunner::class)
class OutboxTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val peer = "00000000-0000-4000-8000-0000000000bb"
    private val server = FakeChatServer(me)
    // Like ChatSession's scope: a failed task is swallowed.
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default + CoroutineExceptionHandler { _, _ -> })
    private val network = MutableStateFlow<Any?>(Unit)
    private val keys = AtomicInteger()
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

    private fun key(n: Int) = server.id(4, n)

    private fun outbox(scope: CoroutineScope = this.scope) =
        Outbox(dao, me, server.requests, sync, scope, network, newId = { key(keys.incrementAndGet()) }, backoff = { Backoff(20, 100) })

    private suspend fun eventually(condition: suspend () -> Boolean) {
        withTimeout(5_000) { while (!condition()) delay(10) }
    }

    private suspend fun loadedChannel(n: Int): String {
        val roomId = server.addChannel(n)
        assertNull(sync.syncNow())
        return roomId
    }

    private suspend fun stored(roomId: String) = dao.storedMessages(roomId).map { it.text }

    private suspend fun queue(roomId: String) = dao.storedOutgoing(roomId)

    private fun sends() = server.calls().filter { it.startsWith("send ") }

    private suspend fun within(ms: Long, condition: suspend () -> Boolean): Boolean =
        withTimeoutOrNull(ms) { while (!condition()) delay(20); true } ?: false

    private fun sql(statement: String) = database.openHelper.writableDatabase.execSQL(statement)

    // Review of 2440b66. Each of these failed on it.

    /**
     * Stage 3 accepts that a listing during which more than a page of rooms
     * moves deletes some as unlisted, since the next sync brings them and
     * their history back. The queue exists only on this device: a room with
     * unsent messages is deleted only once the server confirms it is gone.
     */
    @Test
    fun aRoomMissedByAListingKeepsItsQueue() = runBlocking {
        // Listed as R6 R5 | R4 R3 | R2 R1 with two rooms per page.
        val rooms = (1..6).map { server.addChannel(it) }
        val target = rooms[0]
        sync = ChatSync(dao, me, server.requests, scope, System::currentTimeMillis, ChatSync.Limits(roomPage = 2))
        assertNull(sync.syncNow())
        network.value = null
        outbox().send(target, "pending")

        // After the second page, the target and then two rooms of the first
        // page get messages: the last page and the first page read again both
        // miss the target, and the listing is complete.
        val armed = AtomicBoolean(true)
        val pages = AtomicInteger()
        server.afterRoomPage = {
            if (armed.get() && pages.incrementAndGet() == 2) {
                armed.set(false)
                server.post(target, sender = peer)
                server.post(rooms[5], sender = peer)
                server.post(rooms[4], sender = peer)
            }
        }
        assertNull(sync.syncNow())
        assertNull(sync.syncNow())
        assertNotNull(dao.room(target))

        assertEquals(listOf("pending"), queue(target).map { it.text })
    }

    // Review of 3b14540.

    private fun unbudgetedOutbox() = Outbox(
        dao, me, server.requests, sync, scope, network,
        newId = { key(keys.incrementAndGet()) },
        backoff = { Backoff(20, 100) },
        budget = RequestBudget(600_000, 1_000, System::currentTimeMillis),
    )

    /**
     * Rooms that wait for a permit while two sends are under way must not send
     * inside the pause a 429 to one of them starts; only the other send already
     * under way may land in it. Failed on 3b14540.
     */
    @Test
    fun roomsWaitingForAPermitDoNotSendDuringA429Pause() = runBlocking {
        val rooms = (1..6).map { loadedChannel(it) }
        network.value = null
        val outbox = unbudgetedOutbox()
        rooms.forEach { outbox.send(it, "hello") }

        val pausedAt = AtomicLong(0)
        val inPause = AtomicInteger()
        server.intercept = { call ->
            if (!call.startsWith("send ")) {
                null
            } else {
                val now = System.currentTimeMillis()
                // The fake answers 429 with Retry-After: 1.
                if (pausedAt.compareAndSet(0, now)) {
                    Thread.sleep(50)
                    429
                } else if (now - pausedAt.get() < 900) {
                    inPause.incrementAndGet()
                    429
                } else {
                    null
                }
            }
        }
        network.value = Unit

        assertTrue(within(10_000) { rooms.all { server.sent(it).isNotEmpty() } })
        assertTrue("sends inside the pause: ${inPause.get()}", inPause.get() <= 1)
    }

    /**
     * Messages the user writes in quick succession are not held by the send
     * budget: first attempts draw on it without waiting, repeats wait. Failed
     * on 3b14540.
     */
    @Test
    fun quickMessagesAreNotHeldByTheSendBudget() = runBlocking {
        val room = loadedChannel(1)
        val outbox = Outbox(
            dao, me, server.requests, sync, scope, network,
            newId = { key(keys.incrementAndGet()) },
            budget = RequestBudget(perMinute = 60, burst = 3, clock = System::currentTimeMillis),
        )

        // The burst and as much again in debt.
        repeat(6) { outbox.send(room, "ok $it") }

        assertTrue(within(1_500) { server.sent(room).size == 6 })
    }

    /**
     * sendRoom and sendNext under concurrent queuing, lost answers, 503s and
     * database failures: every message arrives once, in queue order per room,
     * and the queue empties.
     */
    @Test
    fun sendingStaysInOrderAndOnceThroughFailures() = runBlocking {
        val rooms = (1..3).map { loadedChannel(it) }
        val random = Random(7)
        server.intercept = { call -> if (call.startsWith("send ") && synchronized(random) { random.nextInt(5) } == 0) 503 else null }
        server.afterSend = { if (synchronized(random) { random.nextInt(8) } == 0) throw IOException("lost") }
        val outbox = unbudgetedOutbox()

        val failures = scope.launch {
            repeat(15) {
                delay(60)
                runCatching { sql("ALTER TABLE outbox RENAME TO outbox_x") }
                delay(15)
                runCatching { sql("ALTER TABLE outbox_x RENAME TO outbox") }
            }
        }
        rooms.map { room ->
            scope.async {
                for (i in 1..25) {
                    while (!runCatching { outbox.send(room, "m$i") }.getOrDefault(false)) delay(5)
                    if (i % 5 == 0) delay(synchronized(random) { random.nextLong(1, 30) })
                }
            }
        }.awaitAll()
        failures.join()
        runCatching { sql("ALTER TABLE outbox_x RENAME TO outbox") }

        val emptied = within(20_000) { rooms.all { queue(it).isEmpty() } }
        assertTrue(rooms.flatMap { queue(it) }.joinToString { "${it.text}:${it.state}:${it.sequence}" }, emptied)
        for (room in rooms) {
            assertEquals((1..25).map { "m$it" }, server.sent(room).map { it.text })
        }
    }

    /**
     * A queue written offline goes within the send budget when a network
     * appears: first attempts may run it into debt of at most its burst, not
     * further. Failed on 6e3a890 (all 40 at once).
     */
    @Test
    fun aQueueWrittenOfflineIsDrainedWithinTheSendBudget() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        val outbox = Outbox(
            dao, me, server.requests, sync, scope, network,
            newId = { key(keys.incrementAndGet()) },
            budget = RequestBudget(Outbox.SENDS_PER_MINUTE, Outbox.SEND_BURST, System::currentTimeMillis),
        )
        repeat(40) { outbox.send(room, "offline $it") }

        network.value = Unit
        delay(2_000)

        val sent = server.sent(room).size
        assertTrue("sent within 2 s: $sent", sent <= 2 * Outbox.SEND_BURST + 1)
    }

    /**
     * A database failure while the answer is applied must not leave the row
     * sent but never resolved: nothing but a later sync would resolve it.
     * Seen once in the stress test above on 73ea811.
     */
    @Test
    fun aFailureWhileApplyingTheAnswerDoesNotStrandTheRow() = runBlocking {
        val room = loadedChannel(1)
        val broken = AtomicBoolean(true)
        server.afterSend = {
            if (broken.compareAndSet(true, false)) {
                sql("ALTER TABLE rooms RENAME TO rooms_unavailable")
                scope.launch {
                    delay(300)
                    sql("ALTER TABLE rooms_unavailable RENAME TO rooms")
                }
            }
        }
        val outbox = outbox()

        outbox.send(room, "hello")

        val emptied = within(5_000) { queue(room).isEmpty() }
        assertTrue(queue(room).joinToString { "${it.state}:${it.sequence}" } + " " + server.calls(), emptied)
        assertEquals(listOf("hello"), stored(room))
        assertEquals(1, server.sent(room).size)
    }

    /** The rooms one sync asks about are bounded; later syncs take the rest. */
    @Test
    fun unlistedRoomsWithQueuesAreConfirmedWithinABudget() = runBlocking {
        sync = ChatSync(dao, me, server.requests, scope, System::currentTimeMillis, ChatSync.Limits(unlistedChecks = 3))
        val rooms = (1..5).map { server.addChannel(it) }
        assertNull(sync.syncNow())
        network.value = null
        val outbox = outbox()
        rooms.forEach { outbox.send(it, "pending") }
        rooms.forEach { server.removeRoom(it) }

        assertNull(sync.syncNow())
        assertEquals(3, server.calls().count { it.startsWith("room ") })
        assertEquals(2, dao.rooms().size)

        assertNull(sync.syncNow())
        assertTrue(dao.rooms().isEmpty())
    }

    /** A failure of the check keeps the room and its queue until a later sync. */
    @Test
    fun anUnlistedRoomStaysWhileTheServerCannotConfirm() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        outbox().send(room, "pending")
        server.removeRoom(room)
        server.intercept = { if (it == "room $room") 503 else null }

        assertNull(sync.syncNow())
        assertEquals(listOf("pending"), queue(room).map { it.text })

        server.intercept = { null }
        assertNull(sync.syncNow())
        assertNull(dao.room(room))
    }

    /** A database failure while starting rooms must not end sending for the life of the process. */
    @Test
    fun aDatabaseErrorWhileStartingRoomsDoesNotStopSending() = runBlocking {
        val room = loadedChannel(1)
        sql("ALTER TABLE outbox RENAME TO outbox_unavailable")
        val outbox = outbox()
        delay(300)
        sql("ALTER TABLE outbox_unavailable RENAME TO outbox")

        outbox.send(room, "hello")
        outbox.kick()

        assertTrue(within(3_000) { server.sent(room).isNotEmpty() })
    }

    /** Nor may one between two sends leave the room marked as being sent. */
    @Test
    fun aDatabaseErrorBetweenSendsDoesNotStickTheRoom() = runBlocking {
        val room = loadedChannel(1)
        val failing = AtomicBoolean(true)
        val attempts = AtomicInteger()
        server.intercept = { if (it == "send $room" && failing.get()) 503.also { attempts.incrementAndGet() } else null }
        val outbox = outbox()
        outbox.send(room, "hello")
        assertTrue(within(3_000) { attempts.get() >= 1 })

        sql("ALTER TABLE outbox RENAME TO outbox_unavailable")
        delay(500)
        sql("ALTER TABLE outbox_unavailable RENAME TO outbox")
        failing.set(false)

        outbox.send(room, "again")
        outbox.kick()

        assertTrue(within(3_000) { server.sent(room).map { it.text } == listOf("hello", "again") })
    }

    /** A failed message is the room's preview only until a newer message is stored. */
    @Test
    fun aNewerMessageFromAPeerIsThePreviewNotAnOldFailedOne() = runBlocking {
        val room = loadedChannel(1)
        server.intercept = { if (it == "send $room") 400 else null }
        outbox().send(room, "rejected")
        eventually { queue(room).singleOrNull()?.state == OutgoingEntity.FAILED }
        assertEquals("rejected", dao.roomList(me).first().single().pendingText)
        server.intercept = { null }

        sync.onEvent(Frame.MessageCreated(room, server.post(room, sender = peer, text = "newer")))
        eventually { dao.storedMessages(room).isNotEmpty() }

        assertNull(dao.roomList(me).first().single().pendingText)
    }

    /**
     * A failed send is repeated per room; without a common budget, a Chat
     * outage with many queued rooms would exceed the Gateway's limit and its
     * 429 would pause sync too.
     */
    @Test
    fun repeatedFailuresInManyRoomsKeepToTheSendBudget() = runBlocking {
        val rooms = (1..6).map { loadedChannel(it) }
        server.intercept = { if (it.startsWith("send ")) 503 else null }
        val outbox = Outbox(
            dao, me, server.requests, sync, scope, network,
            newId = { key(keys.incrementAndGet()) },
            backoff = { Backoff(10, 20) },
            budget = RequestBudget(perMinute = 60, burst = 3, clock = System::currentTimeMillis),
        )

        rooms.forEach { outbox.send(it, "hello") }
        delay(1_000)

        // First attempts run the budget into debt of at most its burst; then
        // everything waits, one a second (238 sends on 2440b66).
        assertTrue(sends().size.toString(), sends().size <= 2 * 3 + 1)
    }

    /**
     * Keys are per sender, but a stored message of mine with the same key and
     * another text (the server's 409) proves only that this text was not
     * stored: it must not resolve the failed row.
     */
    @Test
    fun aConflictingStoredMessageDoesNotResolveTheFailedRow() = runBlocking {
        val room = loadedChannel(1)
        server.store(room, me, key(1), "other text")
        assertNull(sync.syncNow())
        val outbox = outbox()
        outbox.send(room, "mine")
        eventually { queue(room).singleOrNull()?.state == OutgoingEntity.FAILED }

        // Any later write of the room runs the resolution.
        sync.onEvent(Frame.MessageCreated(room, server.post(room, sender = peer)))
        eventually { dao.storedMessages(room).size == 2 }

        assertEquals(listOf("mine"), queue(room).map { it.text })
    }

    @Test
    fun aConflictingStoredMessageEditedLaterStillDoesNotResolveTheFailedRow() = runBlocking {
        val room = loadedChannel(1)
        val other = server.store(room, me, key(1), "other text")
        assertNull(sync.syncNow())
        val outbox = outbox()
        outbox.send(room, "mine")
        eventually { queue(room).singleOrNull()?.state == OutgoingEntity.FAILED }
        assertEquals(OutgoingEntity.ERROR_CONFLICT, queue(room).single().error)

        sync.onEvent(server.change(room, other.messageId, "edited other text"))
        eventually { dao.storedMessages(room).single { it.messageId == other.messageId }.revision == 1L }
        // Any later write of the room runs the resolution.
        sync.onEvent(Frame.MessageCreated(room, server.post(room, sender = peer)))
        eventually { dao.storedMessages(room).size == 2 }

        val rejected = queue(room).single()
        assertEquals("mine", rejected.text)
        assertEquals(OutgoingEntity.FAILED, rejected.state)
        assertEquals(OutgoingEntity.ERROR_CONFLICT, rejected.error)
    }

    /** The composer keeps the text unless it was queued. */
    @Test
    fun aMessageForARoomThatIsGoneIsNotReportedAsQueued() = runBlocking {
        val outbox = outbox()

        assertFalse(outbox.send(server.id(1, 99), "hello"))
    }

    @Test
    fun aMessageIsSentAndShownOnce() = runBlocking {
        val room = loadedChannel(1)
        val outbox = outbox()

        assertTrue(outbox.send(room, "hello"))

        eventually { queue(room).isEmpty() }
        assertEquals(listOf("hello"), stored(room))
        assertEquals(listOf("hello"), server.sent(room).map { it.text })
        assertEquals(key(1), dao.storedMessages(room).single().clientMessageId)
    }

    @Test
    fun aLostAnswerIsRepeatedWithTheSameKeyAndStoredOnce() = runBlocking {
        val room = loadedChannel(1)
        val lost = AtomicInteger()
        server.afterSend = { if (lost.getAndIncrement() == 0) throw IOException("connection reset") }
        val outbox = outbox()

        outbox.send(room, "hello")

        eventually { queue(room).isEmpty() }
        assertEquals(listOf("send $room ${key(1)}", "send $room ${key(1)}"), sends())
        assertEquals(1, server.sent(room).size)
        assertEquals(listOf("hello"), stored(room))
    }

    // ADR 0016: a repeat of a send whose message was edited or deleted since is
    // answered with the message as it is now, which is still the queued message.
    @Test
    fun aRepeatAnsweredWithTheMessageAsEditedSinceResolvesTheRow() = runBlocking {
        val room = loadedChannel(1)
        val lost = AtomicInteger()
        server.afterSend = { message ->
            if (lost.getAndIncrement() == 0) {
                server.change(room, message.messageId, "edited on another device")
                throw IOException("connection reset")
            }
        }
        val outbox = outbox()

        outbox.send(room, "hello")

        eventually { queue(room).isEmpty() }
        assertEquals(2, sends().size)
        assertEquals(listOf("edited on another device"), stored(room))
    }

    @Test
    fun anEchoBeforeTheAnswerLeavesOneMessage() = runBlocking {
        val room = loadedChannel(1)
        val resolvedByEcho = MutableStateFlow(false)
        server.afterSend = { message ->
            sync.onEvent(Frame.MessageCreated(room, message))
            eventually { dao.storedMessages(room).isNotEmpty() }
            resolvedByEcho.value = queue(room).isEmpty()
        }
        val outbox = outbox()

        outbox.send(room, "hello")

        eventually { sends().size == 1 && queue(room).isEmpty() }
        delay(100)
        // The echo resolved the row while the request was under way.
        assertTrue(resolvedByEcho.value)
        assertEquals(listOf("hello"), stored(room))
    }

    @Test
    fun anEchoAfterTheAnswerChangesNothing() = runBlocking {
        val room = loadedChannel(1)
        val outbox = outbox()
        outbox.send(room, "hello")
        eventually { queue(room).isEmpty() }

        sync.onEvent(Frame.MessageCreated(room, server.sent(room).single()))
        delay(100)

        assertEquals(listOf("hello"), stored(room))
        assertTrue(queue(room).isEmpty())
    }

    @Test
    fun anAnswerAfterAGapIsShownAsSentUntilCatchUpReachesIt() = runBlocking {
        val room = loadedChannel(1)
        server.postMany(room, 2, sender = peer)
        server.intercept = { if (it == "messages $room") 503 else null }
        val outbox = outbox()

        outbox.send(room, "mine")

        eventually { queue(room).singleOrNull()?.state == OutgoingEntity.SENT }
        assertEquals(3L, queue(room).single().sequence)
        assertTrue(stored(room).isEmpty())

        server.intercept = { null }
        assertNull(sync.syncNow())

        assertEquals(listOf("text 1", "text 2", "mine"), stored(room))
        assertTrue(queue(room).isEmpty())
    }

    @Test
    fun aQueueLeftByAnEndedSessionIsSentByTheNextOne() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        val first = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        outbox(first).send(room, "hello")
        first.cancel()
        network.value = Unit

        outbox()

        eventually { queue(room).isEmpty() }
        assertEquals(listOf("hello"), server.sent(room).map { it.text })
    }

    @Test
    fun aMessageAlreadyFetchedByCatchUpIsNotSentAgain() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        val first = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        outbox(first).send(room, "hello")
        first.cancel()
        // The server stored it before the process died; its answer never arrived.
        server.store(room, me, key(1), "hello")

        assertNull(sync.syncNow())
        assertTrue(queue(room).isEmpty())
        network.value = Unit
        outbox()
        delay(200)

        assertTrue(sends().isEmpty())
        assertEquals(listOf("hello"), stored(room))
    }

    @Test
    fun aTemporaryFailureKeepsTheOrderOfARoom() = runBlocking {
        val room = loadedChannel(1)
        val failures = AtomicInteger()
        server.intercept = { if (it == "send $room" && failures.getAndIncrement() < 2) 503 else null }
        val outbox = outbox()

        outbox.send(room, "first")
        outbox.send(room, "second")

        eventually { queue(room).isEmpty() }
        assertEquals(listOf("first", "second"), server.sent(room).map { it.text })
        assertEquals(listOf(1L, 2L), server.sent(room).map { it.sequence })
        assertEquals(listOf("first", "second"), stored(room))
    }

    @Test
    fun oneRoomsFailuresDoNotHoldBackAnother() = runBlocking {
        val broken = loadedChannel(1)
        val working = loadedChannel(2)
        server.intercept = { if (it == "send $broken") 503 else null }
        val outbox = outbox()

        outbox.send(broken, "stuck")
        outbox.send(working, "goes")

        eventually { queue(working).isEmpty() }
        assertEquals(listOf("goes"), stored(working))
        assertEquals(OutgoingEntity.QUEUED, queue(broken).single().state)
    }

    @Test
    fun aRateLimitPausesSendingAndSync() = runBlocking {
        val room = loadedChannel(1)
        val times = Collections.synchronizedList(mutableListOf<Long>())
        val limited = AtomicInteger()
        server.intercept = { call ->
            if (call == "send $room") {
                times += System.currentTimeMillis()
                if (limited.getAndIncrement() == 0) 429 else null
            } else {
                null
            }
        }
        val outbox = outbox()

        outbox.send(room, "hello")

        // The fake answers with Retry-After: 1; sync waits for it too.
        eventually { sync.gate.remaining() > 0 }
        assertTrue(sync.gate.remaining() > 500)
        eventually { queue(room).isEmpty() }
        assertTrue(times[1] - times[0] >= 900)
    }

    @Test
    fun rejectedMessagesFailWithoutRetries() = runBlocking {
        val room = loadedChannel(1)
        val status = MutableStateFlow(400)
        server.intercept = { if (it == "send $room") status.value else null }
        val outbox = outbox()

        outbox.send(room, "bad")
        eventually { queue(room).singleOrNull()?.state == OutgoingEntity.FAILED }
        assertEquals(OutgoingEntity.ERROR_INVALID, queue(room).single().error)

        status.value = 404
        outbox.send(room, "gone")
        eventually { queue(room).count { it.state == OutgoingEntity.FAILED } == 2 }
        assertEquals(OutgoingEntity.ERROR_NO_ACCESS, queue(room).last().error)

        delay(200)
        assertEquals(2, sends().size)
    }

    @Test
    fun retryKeepsTheKeyAndMovesToTheEnd() = runBlocking {
        val room = loadedChannel(1)
        val status = MutableStateFlow<Int?>(404)
        server.intercept = { if (it == "send $room") status.value else null }
        val outbox = outbox()
        outbox.send(room, "first")
        eventually { queue(room).singleOrNull()?.state == OutgoingEntity.FAILED }
        status.value = 503
        outbox.send(room, "second")
        eventually { sends().size >= 2 }

        status.value = null
        outbox.retry(key(1))

        eventually { queue(room).isEmpty() }
        assertEquals(listOf("second", "first"), server.sent(room).map { it.text })
        assertEquals(key(1), server.sent(room).last().clientMessageId)
    }

    @Test
    fun aConflictIsRetriedUnderANewKey() = runBlocking {
        val room = loadedChannel(1)
        // The key is taken by another text: a bug, or a key generator gone wrong.
        server.store(room, me, key(1), "other text")
        assertNull(sync.syncNow())
        val outbox = outbox()

        outbox.send(room, "mine")
        eventually { queue(room).singleOrNull()?.state == OutgoingEntity.FAILED }
        assertEquals(OutgoingEntity.ERROR_CONFLICT, queue(room).single().error)

        outbox.retry(key(1))

        eventually { queue(room).isEmpty() }
        assertEquals(listOf("other text", "mine"), server.sent(room).map { it.text })
        assertEquals(key(2), server.sent(room).last().clientMessageId)
    }

    @Test
    fun anAnswerThatIsNotTheQueuedMessageFailsIt() = runBlocking {
        val room = loadedChannel(1)
        server.reply = { it.copy(text = "something else") }
        val outbox = outbox()

        outbox.send(room, "hello")

        eventually { queue(room).singleOrNull()?.state == OutgoingEntity.FAILED }
        assertEquals(OutgoingEntity.ERROR_INVALID, queue(room).single().error)
        assertTrue(stored(room).isEmpty())
    }

    @Test
    fun anotherMembersMessageWithTheSameKeyDoesNotResolveTheRow() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        val outbox = outbox()
        outbox.send(room, "mine")
        server.store(room, peer, key(1), "theirs")

        assertNull(sync.syncNow())

        assertEquals(listOf("theirs"), stored(room))
        assertEquals(OutgoingEntity.QUEUED, queue(room).single().state)
        network.value = Unit
        eventually { queue(room).isEmpty() }
        assertEquals(listOf("theirs", "mine"), stored(room))
    }

    @Test
    fun nothingIsSentWithoutANetwork() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        val outbox = outbox()

        outbox.send(room, "hello")
        delay(200)
        assertTrue(sends().isEmpty())

        network.value = Unit
        eventually { queue(room).isEmpty() }
        assertEquals(listOf("hello"), stored(room))
    }

    @Test
    fun aKickCutsTheBackoffShort() = runBlocking {
        val room = loadedChannel(1)
        val failing = MutableStateFlow(true)
        server.intercept = { if (it == "send $room" && failing.value) 503 else null }
        val outbox = Outbox(dao, me, server.requests, sync, scope, network, newId = { key(1) }, backoff = { Backoff(60_000, 60_000) })
        outbox.send(room, "hello")
        eventually { sends().isNotEmpty() }

        failing.value = false
        outbox.kick()

        withTimeout(2_000) { outbox.queuedCount.first { it == 0 } }
        assertEquals(listOf("hello"), stored(room))
    }

    @Test
    fun queuingAndRetryingScheduleTheBackgroundJob() = runBlocking {
        val room = loadedChannel(1)
        server.intercept = { if (it == "send $room") 400 else null }
        val scheduled = AtomicInteger()
        val outbox = Outbox(dao, me, server.requests, sync, scope, network, newId = { key(1) }, onQueued = { scheduled.incrementAndGet() })

        outbox.send(room, "hello")
        assertEquals(1, scheduled.get())
        eventually { queue(room).singleOrNull()?.state == OutgoingEntity.FAILED }
        outbox.retry(key(1))

        assertEquals(2, scheduled.get())
    }

    @Test
    fun plaintextIsNotQueuedForEncryptedOrUnknownRooms() = runBlocking {
        network.value = null
        val outbox = outbox()
        for ((n, mode) in listOf(1 to "e2ee_v1", 2 to "future_mode")) {
            val room = loadedChannel(n)
            dao.addRoom(dao.room(room)!!.copy(encryptionMode = mode))

            assertFalse(outbox.send(room, "must stay local"))
            assertTrue(queue(room).isEmpty())
        }
    }

    @Test
    fun anAlreadyQueuedPlaintextIsNotSentAfterTheRoomBecomesEncrypted() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        val outbox = outbox()
        assertTrue(outbox.send(room, "queued while plain"))
        dao.addRoom(dao.room(room)!!.copy(encryptionMode = "e2ee_v1"))

        network.value = Unit
        outbox.kick()

        assertFalse(within(300) { sends().isNotEmpty() })
        assertEquals(OutgoingEntity.QUEUED, queue(room).single().state)
        assertTrue(server.sent(room).isEmpty())
    }

    @Test
    fun invalidTextIsNotQueued() = runBlocking {
        val room = loadedChannel(1)
        val outbox = outbox()

        assertFalse(outbox.send(room, "  "))

        assertTrue(queue(room).isEmpty())
    }

    @Test
    fun onlyFailedMessagesCanBeDeleted() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        val outbox = outbox()
        outbox.send(room, "queued")

        outbox.delete(key(1))

        assertEquals(1, queue(room).size)
    }

    @Test
    fun queuingMovesTheRoomUpAndPreviewsTheMessage() = runBlocking {
        val first = loadedChannel(1)
        val second = loadedChannel(2)
        network.value = null
        assertEquals(second, dao.roomList(me).first().first().room.roomId)

        outbox().send(first, "pending")

        val top = dao.roomList(me).first().first()
        assertEquals(first, top.room.roomId)
        assertEquals("pending", top.pendingText)
        assertEquals(OutgoingEntity.QUEUED, top.pendingState)
        assertEquals(1, outbox().unsentCount.first())
    }

    @Test
    fun aRoomListingKeepsTheQueue() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        outbox().send(room, "pending")

        // Rooms are upserted: a replace would delete the queue through its foreign key.
        server.post(room, sender = peer)
        assertNull(sync.syncNow())

        assertEquals(listOf("pending"), queue(room).map { it.text })
    }

    @Test
    fun aDeletedRoomTakesItsQueue() = runBlocking {
        val room = loadedChannel(1)
        network.value = null
        outbox().send(room, "pending")

        server.removeRoom(room)
        assertNull(sync.syncNow())

        assertTrue(queue(room).isEmpty())
    }
}
