package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.PresenceDto
import io.github.alexandrkhromov2005.vaultchat.core.net.PresencePage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine

@OptIn(ExperimentalCoroutinesApi::class)
class PresenceTest {
    private val room = "00000000-0000-4000-8000-000000000001"
    private val a = "00000000-0000-4000-8000-0000000000aa"
    private val b = "00000000-0000-4000-8000-0000000000bb"
    private val c = "00000000-0000-4000-8000-0000000000cc"
    private val d = "00000000-0000-4000-8000-0000000000dd"

    private data class Request(val roomId: String, val cursor: String?, val limit: Int)

    private class Harness(
        scheduler: TestCoroutineScheduler,
        room: String,
        initialMembers: Set<String>,
    ) {
        val scope = CoroutineScope(StandardTestDispatcher(scheduler))
        val requests = mutableListOf<Request>()
        var roomExists = true
        var version = 0L
        var members = initialMembers
        var handler: suspend (roomId: String, cursor: String?, limit: Int) -> PresencePage =
            { _, _, _ -> PresencePage(emptyList(), "") }

        val presence = Presence(
            scope = scope,
            clock = { scheduler.currentTime },
            requestPage = { roomId, cursor, limit ->
                requests += Request(roomId, cursor, limit)
                handler(roomId, cursor, limit)
            },
            roomExists = { roomExists },
            rosterVersion = { version },
            memberIds = { members },
        )

        fun close() {
            presence.close()
            scope.cancel()
        }
    }

    private fun dto(userId: String, status: String, lastSeen: String? = null) =
        PresenceDto(userId, status, lastSeen)

    @Test
    fun wireStatusesAreNormalisedAndOnlyRosterMembersAreStored() = runTest {
        val h = Harness(testScheduler, room, setOf(a, b))
        h.handler = { _, _, _ ->
            PresencePage(
                listOf(
                    dto(a, "online", "2026-12-20T10:15:00Z"),
                    dto(b, "away", "2026-12-20T10:16:00Z"),
                    dto(c, "online"),
                ),
                "",
            )
        }
        val watch = h.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()

            assertEquals(setOf(a, b), watch.entries.value.keys)
            assertEquals(MemberPresence(PresenceStatus.ONLINE, null), watch.entries.value[a])
            val away = watch.entries.value[b]
            assertEquals(PresenceStatus.OFFLINE, away?.status)
            assertNotNull(away?.lastSeen)
            assertFalse(c in watch.entries.value)
            assertEquals(1, h.requests.size)
            assertEquals(room, h.requests.single().roomId)
            assertEquals(100, h.requests.single().limit)
            assertTrue(watch.active.value)
        } finally {
            h.close()
        }
    }

    @Test
    fun malformedPresencePagesAreRejectedAsAWhole() {
        val ignoredOnline = presencePage(null, 100, PresencePage(listOf(dto(a, "online", "not a time")), ""))
        assertEquals(MemberPresence(PresenceStatus.ONLINE, null), ignoredOnline.first[a])

        val badPages = listOf(
            PresencePage(listOf(dto(a, "online"), dto(a, "offline")), ""),
            PresencePage(listOf(dto(b, "online"), dto(a, "online")), ""),
            PresencePage(listOf(dto(a, "offline", "not a time")), ""),
            PresencePage(listOf(dto("not-a-uuid", "online")), ""),
            PresencePage(listOf(dto(b.uppercase(), "online")), ""),
            PresencePage(listOf(dto(a, "online")), b),
        )
        for (page in badPages) {
            val failure = runCatching { presencePage(null, 100, page) }.exceptionOrNull()
            assertTrue("expected invalid response for $page", failure is ApiException)
            assertEquals(ApiException.INVALID_RESPONSE, (failure as ApiException).code)
        }
        val over = runCatching {
            presencePage(null, 1, PresencePage(listOf(dto(a, "online"), dto(b, "offline")), ""))
        }.exceptionOrNull()
        assertTrue(over is ApiException)
        val afterCursor = runCatching {
            presencePage(b, 100, PresencePage(listOf(dto(a, "online")), ""))
        }.exceptionOrNull()
        assertTrue(afterCursor is ApiException)
    }

    @Test
    fun malformedPollClearsPreviousAnnotationsButStaysActive() = runTest {
        val h = Harness(testScheduler, room, setOf(a))
        var page = PresencePage(listOf(dto(a, "online")), "")
        h.handler = { _, _, _ -> page }
        val watch = h.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()
            assertEquals(MemberPresence(PresenceStatus.ONLINE), watch.entries.value[a])

            page = PresencePage(listOf(dto(a, "online"), dto(a, "offline")), "")
            advanceTimeBy(60_000)
            runCurrent()

            assertTrue(watch.entries.value.isEmpty())
            assertTrue(watch.active.value)
            assertEquals(2, h.requests.size)
        } finally {
            h.close()
        }
    }

    @Test
    fun serviceUnavailableBecomesUnknownAndWaitsForTheNextInterval() = runTest {
        var fail = true
        val h = Harness(testScheduler, room, setOf(a))
        h.handler = { _, _, _ ->
            if (fail) throw ApiException(503, "unavailable", "down")
            PresencePage(listOf(dto(a, "online")), "")
        }
        val watch = h.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()
            assertTrue(watch.entries.value.isEmpty())
            assertTrue(watch.active.value)
            assertEquals(1, h.requests.size)
            runCurrent()
            assertEquals(1, h.requests.size)

            fail = false
            advanceTimeBy(59_999)
            runCurrent()
            assertEquals(1, h.requests.size)
            advanceTimeBy(1)
            runCurrent()
            assertEquals(2, h.requests.size)
            assertEquals(MemberPresence(PresenceStatus.ONLINE), watch.entries.value[a])
        } finally {
            h.close()
        }
    }

    @Test
    fun tooManyRequestsHonoursRetryAfterAndRefreshCannotBypassIt() = runTest {
        var calls = 0
        val h = Harness(testScheduler, room, setOf(a))
        h.handler = { _, _, _ ->
            if (calls++ == 0) throw ApiException(429, "rate_limited", "slow", retryAfterSeconds = 90L)
            PresencePage(listOf(dto(a, "online")), "")
        }
        val watch = h.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()
            assertEquals(1, h.requests.size)
            assertTrue(watch.entries.value.isEmpty())
            assertTrue(watch.active.value)

            h.presence.refresh()
            runCurrent()
            assertEquals(1, h.requests.size)
            advanceTimeBy(89_999)
            runCurrent()
            assertEquals(1, h.requests.size)
            h.presence.refresh()
            runCurrent()
            assertEquals(1, h.requests.size)
            advanceTimeBy(1)
            runCurrent()
            assertEquals(2, h.requests.size)
            assertEquals(MemberPresence(PresenceStatus.ONLINE), watch.entries.value[a])
        } finally {
            h.close()
        }
    }

    @Test
    fun aPollStopsAfterThreePages() = runTest {
        val h = Harness(testScheduler, room, setOf(a, b, c, d))
        h.handler = { _, cursor, _ ->
            when (cursor) {
                null -> PresencePage(listOf(dto(a, "online")), a)
                a -> PresencePage(listOf(dto(b, "offline")), b)
                b -> PresencePage(listOf(dto(c, "unknown")), c)
                else -> error("asked past the three-page cap")
            }
        }
        val watch = h.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()
            assertEquals(listOf<String?>(null, a, b), h.requests.map { it.cursor })
            assertEquals(setOf(a, b, c), watch.entries.value.keys)
            assertEquals(MemberPresence(PresenceStatus.OFFLINE, null), watch.entries.value[c])
            assertFalse(d in watch.entries.value)
        } finally {
            h.close()
        }
    }

    @Test
    fun anEmptyRosterNeverStoresExtraneousIds() = runTest {
        val h = Harness(testScheduler, room, emptySet())
        h.handler = { _, _, _ ->
            PresencePage(listOf(dto(a, "offline", "2026-12-20T10:15:00Z")), "")
        }
        val watch = h.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()
            assertEquals(1, h.requests.size)
            assertTrue(watch.entries.value.isEmpty())
            assertTrue(watch.active.value)
        } finally {
            h.close()
        }
    }

    @Test
    fun rapidReopenSharesTheSixtySecondInterval() = runTest {
        val h = Harness(testScheduler, room, setOf(a))
        h.handler = { _, _, _ -> PresencePage(listOf(dto(a, "online")), "") }
        val first = h.presence.watch(room)
        val second = h.presence.watch(room)
        try {
            assertTrue(first.start())
            runCurrent()
            assertEquals(1, h.requests.size)
            first.stop()
            runCurrent()
            assertFalse(first.active.value)
            assertTrue(first.entries.value.isEmpty())

            assertTrue(second.start())
            runCurrent()
            assertEquals(1, h.requests.size)
            assertTrue(second.active.value)
            assertTrue(second.entries.value.isEmpty())
            advanceTimeBy(59_999)
            runCurrent()
            assertEquals(1, h.requests.size)
            advanceTimeBy(1)
            runCurrent()
            assertEquals(2, h.requests.size)
            assertEquals(MemberPresence(PresenceStatus.ONLINE), second.entries.value[a])
        } finally {
            h.close()
        }
    }

    @Test
    fun reconnectRefreshIsBoundByTheSharedInterval() = runTest {
        val h = Harness(testScheduler, room, setOf(a))
        h.handler = { _, _, _ -> PresencePage(listOf(dto(a, "online")), "") }
        val watch = h.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()
            assertEquals(1, h.requests.size)
            repeat(10) {
                advanceTimeBy(5_000)
                h.presence.refresh()
                runCurrent()
                assertEquals(1, h.requests.size)
            }
            advanceTimeBy(9_999)
            runCurrent()
            assertEquals(1, h.requests.size)
            h.presence.refresh()
            runCurrent()
            assertEquals(1, h.requests.size)
            advanceTimeBy(1)
            runCurrent()
            assertEquals(2, h.requests.size)
        } finally {
            h.close()
        }
    }

    @Test
    fun aLateAnswerForAStoppedWatchCannotReplaceTheCurrentWatch() = runTest {
        var lateResume: ((PresencePage) -> Unit)? = null
        var first = true
        val h = Harness(testScheduler, room, setOf(a, b))
        h.handler = { _, _, _ ->
            if (first) {
                first = false
                suspendCoroutine { continuation -> lateResume = { continuation.resume(it) } }
            } else {
                PresencePage(listOf(dto(b, "online")), "")
            }
        }
        val old = h.presence.watch(room)
        val fresh = h.presence.watch(room)
        try {
            assertTrue(old.start())
            runCurrent()
            assertNotNull(lateResume)
            old.stop()
            runCurrent()

            assertTrue(fresh.start())
            advanceTimeBy(60_000)
            runCurrent()
            assertTrue(fresh.active.value)
            assertTrue(fresh.entries.value.isEmpty())
            assertEquals(1, h.requests.size)

            val resume = lateResume
            lateResume = null
            assertNotNull(resume)
            resume!!.invoke(PresencePage(listOf(dto(a, "online")), ""))
            runCurrent()
            assertEquals(setOf(b), fresh.entries.value.keys)
            assertEquals(MemberPresence(PresenceStatus.ONLINE), fresh.entries.value[b])
            assertTrue(old.entries.value.isEmpty())
            assertFalse(old.active.value)
            assertEquals(2, h.requests.size)
        } finally {
            lateResume?.invoke(PresencePage(emptyList(), ""))
            h.close()
        }
    }

    @Test
    fun closeIsTerminalAndDropsLateAnswers() = runTest {
        var lateResume: ((PresencePage) -> Unit)? = null
        var calls = 0
        val h = Harness(testScheduler, room, setOf(a))
        h.handler = { _, _, _ ->
            if (calls++ == 0) {
                PresencePage(listOf(dto(a, "online")), "")
            } else {
                suspendCoroutine { continuation -> lateResume = { continuation.resume(it) } }
            }
        }
        val watch = h.presence.watch(room)
        val stale = h.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()
            assertEquals(MemberPresence(PresenceStatus.ONLINE), watch.entries.value[a])
            advanceTimeBy(60_000)
            runCurrent()
            assertNotNull(lateResume)

            h.presence.close()
            assertFalse(watch.active.value)
            assertTrue(watch.entries.value.isEmpty())

            lateResume!!.invoke(PresencePage(listOf(dto(a, "offline")), ""))
            runCurrent()
            assertTrue(watch.entries.value.isEmpty())
            assertFalse(watch.active.value)

            assertFalse(watch.start())
            assertFalse(stale.start())
            h.presence.refresh()
            advanceTimeBy(120_000)
            runCurrent()
            assertEquals(2, h.requests.size)
            assertTrue(stale.entries.value.isEmpty())
            assertFalse(stale.active.value)
        } finally {
            h.close()
        }
    }

    @Test
    fun roomOrAccountLossStopsPolling() = runTest {
        for (status in listOf(401, 404)) {
            val h = Harness(testScheduler, room, setOf(a))
            h.handler = { _, _, _ -> throw ApiException(status, "ended", "ended") }
            val watch = h.presence.watch(room)
            try {
                assertTrue(watch.start())
                runCurrent()
                assertEquals(1, h.requests.size)
                assertFalse(watch.active.value)
                assertTrue(watch.entries.value.isEmpty())

                h.presence.refresh()
                advanceTimeBy(120_000)
                runCurrent()
                assertEquals(1, h.requests.size)
            } finally {
                h.close()
            }
        }

        val gone = Harness(testScheduler, room, setOf(a))
        gone.roomExists = false
        gone.handler = { _, _, _ -> error("must not request a missing room") }
        val watch = gone.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()
            assertTrue(gone.requests.isEmpty())
            assertFalse(watch.active.value)
            assertTrue(watch.entries.value.isEmpty())
        } finally {
            gone.close()
        }
    }

    @Test
    fun rosterChangeOrRoomLossDuringPollPreventsPublishing() = runTest {
        val changed = Harness(testScheduler, room, setOf(a))
        var bump = true
        changed.handler = { _, _, _ ->
            if (bump) {
                bump = false
                changed.version = 1L
            }
            PresencePage(listOf(dto(a, "online")), "")
        }
        val watch = changed.presence.watch(room)
        try {
            assertTrue(watch.start())
            runCurrent()
            assertEquals(1, changed.requests.size)
            assertTrue(watch.entries.value.isEmpty())
            assertTrue(watch.active.value)

            advanceTimeBy(60_000)
            runCurrent()
            assertEquals(2, changed.requests.size)
            assertEquals(MemberPresence(PresenceStatus.ONLINE), watch.entries.value[a])
        } finally {
            changed.close()
        }

        val lost = Harness(testScheduler, room, setOf(a))
        lost.handler = { _, _, _ ->
            lost.roomExists = false
            PresencePage(listOf(dto(a, "online")), "")
        }
        val goneWatch = lost.presence.watch(room)
        try {
            assertTrue(goneWatch.start())
            runCurrent()
            assertEquals(1, lost.requests.size)
            assertFalse(goneWatch.active.value)
            assertTrue(goneWatch.entries.value.isEmpty())
            advanceTimeBy(120_000)
            runCurrent()
            assertEquals(1, lost.requests.size)
        } finally {
            lost.close()
        }
    }
}
