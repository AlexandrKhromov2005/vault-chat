package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.PresencePage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/** What a complete, valid poll says about one member. */
enum class PresenceStatus { ONLINE, OFFLINE }

/** [lastSeen] is the server's rounded minute in microseconds; null when unknown. */
data class MemberPresence(val status: PresenceStatus, val lastSeen: Long? = null)

/**
 * A page of presence entries, validated like the member roster it mirrors
 * (docs/presence.md). Returns the entries by user ID and the next cursor, or
 * null at the end. Any malformed page is rejected as a whole; `online` ignores
 * any `last_seen`, and no status other than `online` is taken as online.
 */
internal fun presencePage(
    cursor: String?,
    limit: Int,
    page: PresencePage,
): Pair<Map<String, MemberPresence>, String?> {
    if (page.presence.size > limit) throw invalid("presence page over its limit")
    val entries = LinkedHashMap<String, MemberPresence>(page.presence.size)
    for (entry in page.presence) {
        val userId = entry.userId
        val canonical = userId.takeIf(::isUuid) ?: throw invalid("user_id is not a UUID")
        if (canonical != canonical.lowercase()) throw invalid("user_id is not lowercase")
        val status = if (entry.status == "online") PresenceStatus.ONLINE else PresenceStatus.OFFLINE
        val lastSeen = if (status == PresenceStatus.ONLINE) null else {
            entry.lastSeen?.let { parseMicros(it) ?: throw invalid("last_seen is not a time") }
        }
        if (entries.put(userId, MemberPresence(status, lastSeen)) != null) throw invalid("member twice in presence")
    }
    val ids = listOfNotNull(cursor) + entries.keys
    ids.zipWithNext().forEach { (before, after) ->
        if (after <= before) throw invalid("presence is not in ascending order after the cursor")
    }
    val next = page.nextCursor.ifEmpty { null }
    if (next != null && next != entries.keys.lastOrNull()) throw invalid("presence cursor is not the last member")
    return entries to next
}

/**
 * Polls presence for the visible members screen of one session, in memory
 * only. A poll reads at most three pages of 100 and all polls share one
 * minimum interval and one bounded 429 pause across the session, so closing
 * and reopening a screen cannot multiply requests. Stops and clears on
 * cancellation, a missing room or roster change; late answers from a stopped
 * or replaced watch cannot reach the next one.
 */
class Presence(
    private val scope: CoroutineScope,
    private val clock: () -> Long,
    private val requestPage: suspend (roomId: String, cursor: String?, limit: Int) -> PresencePage,
    private val roomExists: suspend (roomId: String) -> Boolean,
    private val rosterVersion: (roomId: String) -> Long = { 0L },
    private val memberIds: suspend (roomId: String) -> Set<String>,
    val limits: Limits = Limits(),
) {
    data class Limits(
        val pageSize: Int = 100,
        val maxPages: Int = 3,
        val intervalMs: Long = 60_000L,
    )

    private val lock = Any()
    private val wake = Channel<Unit>(Channel.CONFLATED)
    private val fetchLock = Mutex()

    // One active watch per session; its generation makes late or replaced
    // answers harmless. Closing the presence is terminal.
    private var generation = 0L
    private var active: Watch? = null
    private var activeJob: Job? = null
    private var closed = false

    // Session-wide budget, kept across screens and reopens.
    private var lastAttemptAt: Long? = null
    private var retryAt = 0L

    /** A screen's view of the active room; inactive until [Watch.start]. */
    inner class Watch internal constructor(val roomId: String) {
        private val mutableEntries = MutableStateFlow<Map<String, MemberPresence>>(emptyMap())
        private val mutableActive = MutableStateFlow(false)

        /** Only members whose presence the last complete poll returned; absent means unknown. */
        val entries: StateFlow<Map<String, MemberPresence>> = mutableEntries.asStateFlow()

        /** True while this watch is active, including while its presence is unknown. */
        val active: StateFlow<Boolean> = mutableActive.asStateFlow()

        /** Starts watching unless the presence is closed; false when a stale watch is rejected. */
        fun start(): Boolean = this@Presence.start(this)

        fun stop() = this@Presence.stop(this)

        internal fun publish(entries: Map<String, MemberPresence>) {
            mutableEntries.value = entries
        }

        internal fun clear() {
            mutableEntries.value = emptyMap()
        }

        internal fun activate() {
            mutableActive.value = true
        }

        internal fun deactivate() {
            mutableActive.value = false
            mutableEntries.value = emptyMap()
        }
    }

    /** A watch for [roomId], not polling until [Watch.start]. */
    fun watch(roomId: String): Watch = Watch(roomId)

    /**
     * Asks the active watch to poll when the shared budget permits; a
     * reconnect uses the same interval and pauses as scheduled polls.
     */
    fun refresh() {
        val running = synchronized(lock) { active != null }
        if (running) wake.trySend(Unit)
    }

    /** Stops every watch, clears its annotations and makes later starts no-ops, such as when the account ends. */
    fun close() {
        var job: Job? = null
        synchronized(lock) {
            closed = true
            generation++
            active?.deactivate()
            active = null
            job = activeJob
            activeJob = null
        }
        job?.cancel()
    }

    private fun start(watch: Watch): Boolean {
        var previousJob: Job? = null
        var currentGeneration = 0L
        synchronized(lock) {
            if (closed) return false
            if (active === watch && activeJob?.isActive == true) return true
            val previous = active
            if (previous != null && previous !== watch) previous.deactivate()
            previousJob = activeJob
            generation++
            currentGeneration = generation
            watch.clear()
            watch.activate()
            active = watch
            activeJob = null
        }
        previousJob?.cancel()
        val job = scope.launch { runLoop(watch, currentGeneration) }
        val keep = synchronized(lock) {
            if (!closed && active === watch && generation == currentGeneration) {
                activeJob = job
                true
            } else {
                false
            }
        }
        if (!keep) job.cancel()
        return keep
    }

    private fun stop(watch: Watch) {
        var job: Job? = null
        synchronized(lock) {
            watch.deactivate()
            if (active === watch) {
                generation++
                active = null
                job = activeJob
                activeJob = null
            }
        }
        job?.cancel()
    }

    private suspend fun runLoop(watch: Watch, generation: Long) {
        try {
            while (true) {
                if (!isCurrent(watch, generation)) return
                val step = fetchLock.withLock {
                    if (!isCurrent(watch, generation)) return@withLock Step.Cancelled
                    if (!isRoomValid(watch.roomId)) return@withLock Step.Stop
                    val now = clock()
                    val due = dueAt(now)
                    if (now < due) return@withLock Step.Wait(due - now)
                    val started = synchronized(lock) {
                        if (!isCurrentLocked(watch, generation)) {
                            false
                        } else {
                            lastAttemptAt = now
                            true
                        }
                    }
                    if (!started) return@withLock Step.Cancelled
                    poll(watch, generation)
                }
                when (step) {
                    Step.Cancelled -> return
                    Step.Stop -> {
                        stopIfCurrent(watch, generation)
                        return
                    }
                    is Step.Wait -> withTimeoutOrNull(step.ms) { wake.receive() }
                    is Step.Success -> if (!publishIfCurrent(watch, generation, step.entries)) return
                    Step.Unknown -> if (!clearIfCurrent(watch, generation)) return
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            clearIfCurrent(watch, generation)
        } finally {
            synchronized(lock) {
                if (active === watch && this.generation == generation) {
                    watch.deactivate()
                    active = null
                    activeJob = null
                }
            }
        }
    }

    private suspend fun poll(watch: Watch, generation: Long): Step {
        val roomId = watch.roomId
        val version = rosterVersion(roomId)
        val collected = LinkedHashMap<String, MemberPresence>()
        var cursor: String? = null
        var pages = 0
        try {
            do {
                if (!isCurrent(watch, generation)) return Step.Cancelled
                val page = requestPage(roomId, cursor, limits.pageSize)
                if (!isCurrent(watch, generation)) return Step.Cancelled
                val (read, next) = presencePage(cursor, limits.pageSize, page)
                collected.putAll(read)
                cursor = next
                pages++
            } while (cursor != null && pages < limits.maxPages)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            if (e.status == 429) pauseForRateLimit(e.retryAfterSeconds)
            return when (e.status) {
                401, 404 -> Step.Stop
                else -> Step.Unknown
            }
        } catch (e: Exception) {
            return Step.Unknown
        }
        if (!isCurrent(watch, generation)) return Step.Cancelled
        if (!isRoomValid(roomId)) return Step.Stop
        if (rosterVersion(roomId) != version) return Step.Unknown
        val members = try {
            memberIds(roomId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return Step.Unknown
        }
        if (!isCurrent(watch, generation)) return Step.Cancelled
        if (!isRoomValid(roomId)) return Step.Stop
        if (rosterVersion(roomId) != version) return Step.Unknown
        val current = members.toSet()
        val entries = collected.filterKeys { it in current }
        return Step.Success(entries)
    }

    private suspend fun isRoomValid(roomId: String): Boolean = try {
        roomExists(roomId)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        false
    }

    private fun dueAt(now: Long): Long = synchronized(lock) {
        val next = lastAttemptAt?.let { saturatingAdd(it, limits.intervalMs) } ?: now
        maxOf(next, retryAt)
    }

    private fun pauseForRateLimit(retryAfterSeconds: Long?) {
        // Clamp before multiplying so a huge Retry-After cannot overflow.
        val seconds = (retryAfterSeconds ?: DEFAULT_RETRY_AFTER_SECONDS)
            .coerceIn(1L, RateGate.MAX_PAUSE_MS / 1000L)
        val until = saturatingAdd(clock(), seconds * 1000L)
        synchronized(lock) {
            if (until > retryAt) retryAt = until
        }
    }

    private fun isCurrent(watch: Watch, generation: Long): Boolean = synchronized(lock) {
        isCurrentLocked(watch, generation)
    }

    private fun isCurrentLocked(watch: Watch, generation: Long): Boolean = active === watch && this.generation == generation

    private fun publishIfCurrent(watch: Watch, generation: Long, entries: Map<String, MemberPresence>): Boolean {
        synchronized(lock) {
            if (!isCurrentLocked(watch, generation)) return false
            watch.publish(entries)
            return true
        }
    }

    private fun clearIfCurrent(watch: Watch, generation: Long): Boolean {
        synchronized(lock) {
            if (!isCurrentLocked(watch, generation)) return false
            watch.clear()
            return true
        }
    }

    private fun stopIfCurrent(watch: Watch, generation: Long): Boolean {
        synchronized(lock) {
            if (!isCurrentLocked(watch, generation)) return false
            this.generation++
            watch.deactivate()
            active = null
            activeJob = null
            return true
        }
    }

    private sealed interface Step {
        data object Cancelled : Step
        data object Stop : Step
        data class Wait(val ms: Long) : Step
        data class Success(val entries: Map<String, MemberPresence>) : Step
        data object Unknown : Step
    }

    private companion object {
        const val DEFAULT_RETRY_AFTER_SECONDS = 30L

        fun saturatingAdd(value: Long, delta: Long): Long =
            if (delta > 0 && value > Long.MAX_VALUE - delta) Long.MAX_VALUE else value + delta
    }
}
