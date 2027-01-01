package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.MessageDto
import io.github.alexandrkhromov2005.vaultchat.core.net.ThreadPage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.UUID
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine

@OptIn(ExperimentalCoroutinesApi::class)
class MessageThreadsTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val bob = "00000000-0000-4000-8000-0000000000bb"
    private val room = "00000000-0000-4000-8000-000000000001"
    private val rootA = "00000000-0000-4000-8000-000000000011"
    private val rootB = "00000000-0000-4000-8000-000000000012"
    private val replyA = "00000000-0000-4000-8000-000000000021"
    private val replyB = "00000000-0000-4000-8000-000000000022"
    private val replyC = "00000000-0000-4000-8000-000000000023"
    private val scopes = mutableListOf<CoroutineScope>()

    @After
    fun tearDown() {
        scopes.forEach { it.cancel() }
    }

    private fun TestScope.newController(
        roots: Map<String, StateFlow<MessageEntity?>> = emptyMap(),
        replies: MutableMap<String, MutableStateFlow<List<MessageEntity>>> = mutableMapOf(),
        load: suspend (rootId: String, cursor: String?, after: String?, limit: Int) -> ThreadPageData,
        send: suspend (rootId: String, clientMessageId: String, text: String) -> MessageEntity =
            { _, _, _ -> error("unexpected send") },
        mode: suspend () -> String? = { "plain" },
        newId: () -> String = { UUID.randomUUID().toString() },
        maxReplies: Int = THREAD_MAX_REPLIES,
    ): MessageThreads {
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler))
        scopes += scope
        return MessageThreads(
            scope = scope,
            me = me,
            roomId = room,
            loadPage = load,
            sendReply = send,
            roomMode = mode,
            rootFlow = { rootId -> roots[rootId] ?: MutableStateFlow<MessageEntity?>(null) },
            repliesFlow = { rootId -> replies.getOrPut(rootId) { MutableStateFlow(emptyList()) } },
            newId = newId,
            maxReplies = maxReplies,
        )
    }

    private fun message(
        id: String,
        sequence: Long,
        rootId: String? = null,
        sender: String = bob,
        text: String = "text $sequence",
        revision: Long = 0,
        replyCount: Long = 0,
        lastReplySequence: Long? = null,
        deletedAt: Long? = null,
    ) = MessageEntity(
        roomId = room,
        sequence = sequence,
        messageId = id,
        senderId = sender,
        clientMessageId = "00000000-0000-4000-9000-%012d".format(sequence),
        text = text,
        attachments = "",
        createdAt = sequence * 1000,
        threadRootId = rootId,
        replyCount = replyCount,
        lastReplySequence = lastReplySequence,
        deletedAt = deletedAt,
        revision = revision,
    )

    private fun dto(
        id: String,
        sequence: Long,
        threadRootId: String? = null,
        replyCount: Long = 0,
        lastReplySequence: Long? = null,
    ) = MessageDto(
        messageId = id,
        roomId = room,
        senderId = bob,
        clientMessageId = "00000000-0000-4000-9000-%012d".format(sequence),
        text = "text $sequence",
        sequence = sequence,
        createdAt = "2026-12-21T12:00:00Z",
        threadRootId = threadRootId,
        replyCount = replyCount,
        lastReplySequence = lastReplySequence,
    )

    private fun rejected(block: () -> Unit) {
        try {
            block()
            fail("accepted")
        } catch (e: ApiException) {
            assertEquals(ApiException.INVALID_RESPONSE, e.code)
        }
    }

    @Test
    fun repliesFromStoredFlowAndServerPageAreMergedInOrder() = runTest {
        val stored = mutableMapOf<String, MutableStateFlow<List<MessageEntity>>>()
        val root = message(rootA, 1, replyCount = 3, lastReplySequence = 5)
        stored[rootA] = MutableStateFlow(listOf(message(replyA, 2, rootA), message(replyB, 4, rootA)))
        val updatedB = message(replyB, 4, rootA, revision = 3)
        val pageC = message(replyC, 5, rootA)
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(root)),
            replies = stored,
            load = { _, _, _, _ -> ThreadPageData(root, listOf(pageC, updatedB), "") },
        )

        controller.open(rootA)
        advanceUntilIdle()

        val replies = controller.state.value.replies
        assertEquals(listOf(replyA, replyB, replyC), replies.map { it.messageId })
        assertEquals(listOf(2L, 4L, 5L), replies.map { it.sequence })
        assertEquals(3L, replies[1].revision)
        assertEquals(5L, controller.state.value.root?.lastReplySequence)
    }

    @Test
    fun strongerRootAggregateAndNewerRevisionAreKeptIndependently() = runTest {
        val storedRoot = message(rootA, 1, replyCount = 1, lastReplySequence = 2, revision = 4, text = "newer root")
        val serverRoot = message(rootA, 1, replyCount = 3, lastReplySequence = 5, revision = 2, text = "older root")
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(storedRoot)),
            load = { _, _, _, _ -> ThreadPageData(serverRoot, emptyList(), "") },
        )

        controller.open(rootA)
        advanceUntilIdle()

        val merged = controller.state.value.root!!
        assertEquals(3L, merged.replyCount)
        assertEquals(5L, merged.lastReplySequence)
        assertEquals(4L, merged.revision)
        assertEquals("newer root", merged.text)
    }

    @Test
    fun mergeKeepsRevisionTiesTombstonesAndStableOrderBeforeTruncating() = runTest {
        val root = message(rootA, 1, revision = 4, replyCount = 3, lastReplySequence = 5)
            .copy(lastReplyAt = 100)
        val rootUpdates = MutableStateFlow<MessageEntity?>(null)
        val a = message(replyA, 2, rootA, revision = 4, deletedAt = 123, text = "a")
        val b = message(replyB, 4, rootA, revision = 3, text = "b")
        val c = message(replyC, 5, rootA, revision = 2, text = "c")
        val stored = MutableStateFlow<List<MessageEntity>>(emptyList())
        val controller = newController(
            roots = mapOf(rootA to rootUpdates),
            replies = mutableMapOf(rootA to stored),
            load = { _, _, _, _ -> ThreadPageData(root, listOf(c, a, b), "") },
            maxReplies = 3,
        )
        controller.open(rootA)
        advanceUntilIdle()
        assertEquals(listOf(a, b, c), controller.state.value.replies)

        val newerB = b.copy(revision = 8, deletedAt = 456, text = "new b")
        stored.value = listOf(
            a.copy(revision = 1, deletedAt = null, text = "old a"),
            newerB,
            c.copy(text = "equal revision c"),
            newerB.copy(revision = 2, deletedAt = null),
        )
        rootUpdates.value = root.copy(revision = 5, text = "new root", lastReplyAt = 999, deletedAt = 321)
        advanceUntilIdle()
        assertEquals(listOf(a, newerB, c), controller.state.value.replies)
        val mergedRoot = controller.state.value.root!!
        assertEquals(root.copy(revision = 5, text = "new root", deletedAt = 321), mergedRoot)

        val d = message("00000000-0000-4000-8000-000000000024", 5, rootA, revision = 1)
        stored.value = listOf(d, newerB.copy(revision = 9, deletedAt = null))
        rootUpdates.value = root.copy(revision = 3, replyCount = 4, lastReplySequence = 6, lastReplyAt = 777)
        advanceUntilIdle()
        assertEquals(listOf(newerB.copy(revision = 9), c, d), controller.state.value.replies)
        assertEquals(mergedRoot.copy(replyCount = 4, lastReplySequence = 6, lastReplyAt = 777), controller.state.value.root)
    }

    @Test
    fun aLatePageForAnOldThreadCannotReplaceTheNewThread() = runTest {
        var resumeA: ((ThreadPageData) -> Unit)? = null
        val rootAEntity = message(rootA, 1, replyCount = 1, lastReplySequence = 2)
        val rootBEntity = message(rootB, 1, replyCount = 1, lastReplySequence = 3)
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(rootAEntity), rootB to MutableStateFlow(rootBEntity)),
            load = { rootId, _, _, _ ->
                if (rootId == rootA) {
                    suspendCoroutine<ThreadPageData> { continuation ->
                        resumeA = { page -> continuation.resume(page) }
                    }
                } else {
                    ThreadPageData(rootBEntity, listOf(message(replyB, 3, rootB)), "")
                }
            },
        )

        controller.open(rootA)
        runCurrent()
        assertNotNull(resumeA)
        controller.open(rootB)
        advanceUntilIdle()
        assertEquals(listOf(replyB), controller.state.value.replies.map { it.messageId })

        resumeA!!(ThreadPageData(rootAEntity, listOf(message(replyA, 2, rootA)), ""))
        advanceUntilIdle()

        assertEquals(rootB, controller.state.value.rootId)
        assertEquals(listOf(replyB), controller.state.value.replies.map { it.messageId })
        assertNull(controller.state.value.error)
    }

    @Test
    fun explicitRetrySendReusesThePendingKeyAndText() = runTest {
        val sent = mutableListOf<Triple<String, String, String>>()
        var attempts = 0
        val root = message(rootA, 1, replyCount = 1, lastReplySequence = 2)
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(root)),
            load = { _, _, _, _ -> ThreadPageData(root, emptyList(), "") },
            send = { rootId, key, text ->
                sent += Triple(rootId, key, text)
                attempts++
                if (attempts == 1) throw ApiException(0, ApiException.NETWORK, "offline")
                message(replyA, 2, rootA, sender = me, text = text)
            },
            newId = { "00000000-0000-4000-9000-000000000001" },
        )

        controller.open(rootA)
        advanceUntilIdle()
        controller.onComposerChange("hello")
        controller.send()
        advanceUntilIdle()
        assertNotNull(controller.state.value.sendError)
        assertEquals(1, sent.size)

        controller.retrySend()
        advanceUntilIdle()

        assertEquals(2, sent.size)
        assertEquals(sent[0], sent[1])
        assertEquals("00000000-0000-4000-9000-000000000001", sent[1].second)
        assertEquals("hello", sent[1].third)
        assertNull(controller.state.value.sendError)
        assertEquals(listOf(replyA), controller.state.value.replies.map { it.messageId })
        assertEquals("", controller.state.value.composer)
    }

    @Test
    fun oneReplyIsInFlightAtATime() = runTest {
        var resume: ((MessageEntity) -> Unit)? = null
        var calls = 0
        val root = message(rootA, 1, replyCount = 1, lastReplySequence = 2)
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(root)),
            load = { _, _, _, _ -> ThreadPageData(root, emptyList(), "") },
            send = { _, _, text ->
                calls++
                suspendCoroutine<MessageEntity> { continuation ->
                    resume = { reply -> continuation.resume(reply) }
                }
                message(replyA, 2, rootA, sender = me, text = text)
            },
        )

        controller.open(rootA)
        advanceUntilIdle()
        controller.onComposerChange("hi")
        controller.send()
        runCurrent()
        assertEquals(1, calls)

        controller.send()
        runCurrent()
        assertEquals(1, calls)

        resume!!(message(replyA, 2, rootA, sender = me, text = "hi"))
        advanceUntilIdle()
        assertEquals(1, calls)
        assertEquals(listOf(replyA), controller.state.value.replies.map { it.messageId })
    }

    @Test
    fun aPendingReplyIsNotRetriedUnderAnotherRoot() = runTest {
        val sent = mutableListOf<Pair<String, String>>()
        val rootAEntity = message(rootA, 1, replyCount = 1, lastReplySequence = 2)
        val rootBEntity = message(rootB, 1)
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(rootAEntity), rootB to MutableStateFlow(rootBEntity)),
            load = { rootId, _, _, _ ->
                if (rootId == rootA) ThreadPageData(rootAEntity, emptyList(), "")
                else ThreadPageData(rootBEntity, emptyList(), "")
            },
            send = { _, key, text ->
                sent += key to text
                throw ApiException(0, ApiException.NETWORK, "offline")
            },
            newId = { "00000000-0000-4000-9000-000000000002" },
        )

        controller.open(rootA)
        advanceUntilIdle()
        controller.onComposerChange("hello")
        controller.send()
        advanceUntilIdle()
        assertEquals(1, sent.size)

        controller.open(rootB)
        advanceUntilIdle()
        controller.retrySend()
        advanceUntilIdle()
        assertEquals(1, sent.size)

        controller.open(rootA)
        advanceUntilIdle()
        controller.retrySend()
        advanceUntilIdle()
        assertEquals(2, sent.size)
        assertEquals(sent[0], sent[1])
    }

    @Test
    fun aDeletedRootStaysReadableAndCannotBeRepliedTo() = runTest {
        val deleted = message(rootA, 1, replyCount = 1, lastReplySequence = 2, deletedAt = 123)
        var sends = 0
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(deleted)),
            load = { _, _, _, _ -> ThreadPageData(deleted, listOf(message(replyA, 2, rootA)), "") },
            send = { _, _, _ ->
                sends++
                error("unexpected send")
            },
        )

        controller.open(rootA)
        advanceUntilIdle()

        assertEquals(listOf(replyA), controller.state.value.replies.map { it.messageId })
        assertTrue(controller.state.value.tombstone)
        assertFalse(controller.state.value.canSend)
        controller.onComposerChange("hello")
        controller.send()
        advanceUntilIdle()
        assertEquals(0, sends)
    }

    @Test
    fun aThreadDoesNotStartInAnEncryptedRoom() = runTest {
        var loads = 0
        val controller = newController(
            load = { _, _, _, _ ->
                loads++
                error("unexpected load")
            },
            mode = { "e2ee_v1" },
        )

        controller.open(rootA)
        advanceUntilIdle()

        assertEquals(0, loads)
        assertNull(controller.state.value.rootId)
        assertEquals(409, controller.state.value.error?.status)
    }

    @Test
    fun sendRechecksTheRoomModeBeforePosting() = runTest {
        var mode = "plain"
        var sends = 0
        val root = message(rootA, 1)
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(root)),
            load = { _, _, _, _ -> ThreadPageData(root, emptyList(), "") },
            send = { _, _, _ ->
                sends++
                error("unexpected send")
            },
            mode = { mode },
        )

        controller.open(rootA)
        advanceUntilIdle()
        mode = "e2ee_v1"
        controller.onComposerChange("hello")
        controller.send()
        advanceUntilIdle()

        assertEquals(0, sends)
        assertFalse(controller.state.value.canSend)
        assertEquals(409, controller.state.value.sendError?.status)
    }

    @Test
    fun aNotFoundThreadClearsTheSelection() = runTest {
        val root = message(rootA, 1, replyCount = 1, lastReplySequence = 2)
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(root)),
            load = { _, _, _, _ -> throw ApiException(404, "not_found", "gone") },
        )

        controller.open(rootA)
        advanceUntilIdle()

        assertNull(controller.state.value.rootId)
        assertTrue(controller.state.value.replies.isEmpty())
        assertEquals(404, controller.state.value.error?.status)
        assertFalse(controller.state.value.canSend)
    }

    @Test
    fun retryRepeatsTheFailedOlderPageCursor() = runTest {
        val olderCalls = mutableListOf<String?>()
        var failOlder = true
        val root = message(rootA, 1, replyCount = 2, lastReplySequence = 5)
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(root)),
            load = { _, cursor, _, _ ->
                if (cursor == null) {
                    ThreadPageData(root, listOf(message(replyC, 5, rootA)), "5")
                } else {
                    olderCalls += cursor
                    if (failOlder) throw ApiException(0, ApiException.NETWORK, "offline")
                    ThreadPageData(root.copy(replyCount = 3, lastReplySequence = 5), listOf(message(replyA, 2, rootA)), "")
                }
            },
        )

        controller.open(rootA)
        advanceUntilIdle()
        controller.loadOlder()
        advanceUntilIdle()
        assertNotNull(controller.state.value.error)
        assertEquals(listOf("5"), olderCalls)

        failOlder = false
        controller.retry()
        advanceUntilIdle()

        assertEquals(listOf("5", "5"), olderCalls)
        assertEquals(listOf(replyA, replyC), controller.state.value.replies.map { it.messageId })
        assertNull(controller.state.value.error)
    }

    @Test
    fun refreshKeepsOlderLoadedRepliesAndMergesNewerOnes() = runTest {
        val requests = mutableListOf<Pair<String?, String?>>()
        val root = message(rootA, 1, replyCount = 2, lastReplySequence = 6)
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(root)),
            load = { _, cursor, after, _ ->
                requests += cursor to after
                when {
                    cursor == null && after == null ->
                        ThreadPageData(root, listOf(message(replyB, 6, rootA)), "6")
                    cursor == "6" ->
                        ThreadPageData(root, listOf(message(replyA, 4, rootA)), "")
                    after == "6" ->
                        ThreadPageData(
                            root.copy(replyCount = 3, lastReplySequence = 7),
                            listOf(message(replyB, 6, rootA), message(replyC, 7, rootA)),
                            "7",
                        )
                    else -> error("unexpected request")
                }
            },
        )

        controller.open(rootA)
        advanceUntilIdle()
        controller.loadOlder()
        advanceUntilIdle()
        assertEquals(listOf(replyA, replyB), controller.state.value.replies.map { it.messageId })

        controller.refresh()
        advanceUntilIdle()

        assertEquals(listOf<Pair<String?, String?>>(null to null, "6" to null, null to "6"), requests)
        assertEquals(listOf(replyA, replyB, replyC), controller.state.value.replies.map { it.messageId })
        assertEquals(7L, controller.state.value.root?.lastReplySequence)
    }

    @Test
    fun refreshUsesServerConfirmedForwardWatermarkNotLiveFlow() = runTest {
        val requests = mutableListOf<Pair<String?, String?>>()
        fun replyId(sequence: Long) = "00000000-0000-4000-8000-%012d".format(sequence + 100)
        val root = message(rootA, 1, replyCount = 7, lastReplySequence = 10)
        val stored = mutableMapOf<String, MutableStateFlow<List<MessageEntity>>>()
        val repliesFlow = MutableStateFlow<List<MessageEntity>>(emptyList())
        stored[rootA] = repliesFlow
        val gap = (5L..10L).map { message(replyId(it), it, rootA) }
        val controller = newController(
            roots = mapOf(rootA to MutableStateFlow(root)),
            replies = stored,
            load = { _, cursor, after, _ ->
                requests += cursor to after
                when {
                    cursor == null && after == null ->
                        ThreadPageData(
                            root.copy(replyCount = 1, lastReplySequence = 4),
                            listOf(message(replyId(4), 4, rootA)),
                            "4",
                        )
                    after == "4" ->
                        ThreadPageData(root, gap.take(3), gap.take(3).last().sequence.toString())
                    after == "7" ->
                        ThreadPageData(root, gap.drop(3), "10")
                    else -> error("unexpected request cursor=$cursor after=$after")
                }
            },
        )

        controller.open(rootA)
        advanceUntilIdle()
        assertEquals(listOf(4L), controller.state.value.replies.map { it.sequence })

        repliesFlow.value = listOf(message(replyId(10), 10, rootA))
        advanceUntilIdle()
        assertEquals(listOf(4L, 10L), controller.state.value.replies.map { it.sequence })

        controller.refresh()
        advanceUntilIdle()

        assertEquals(
            listOf<Pair<String?, String?>>(null to null, null to "4", null to "7"),
            requests,
        )
        assertEquals((4L..10L).toList(), controller.state.value.replies.map { it.sequence })
        assertEquals(7, controller.state.value.replies.map { it.messageId }.toSet().size)
        assertEquals("4", controller.state.value.nextCursor)
        assertEquals(10L, controller.state.value.root?.lastReplySequence)
    }

    @Test
    fun aThreadPageIsCheckedBeforeItIsUsed() {
        val root = dto(rootA, 1, replyCount = 2, lastReplySequence = 5)
        val page = threadPage(
            roomId = room,
            rootId = rootA,
            cursor = null,
            after = null,
            limit = 2,
            page = ThreadPage(
                root = root,
                messages = listOf(dto(replyB, 5, rootA), dto(replyA, 3, rootA)),
                nextCursor = "3",
            ),
        )
        assertEquals(listOf(replyB, replyA), page.replies.map { it.messageId })
        assertEquals("3", page.nextCursor)

        val following = threadPage(
            roomId = room,
            rootId = rootA,
            cursor = null,
            after = "3",
            limit = 2,
            page = ThreadPage(root = root, messages = listOf(dto(replyB, 5, rootA)), nextCursor = "5"),
        )
        assertEquals(listOf(replyB), following.replies.map { it.messageId })
    }

    @Test
    fun malformedThreadPagesAreRejected() {
        val root = dto(rootA, 1, replyCount = 2, lastReplySequence = 5)
        rejected {
            threadPage(room, rootA, null, null, 2, ThreadPage(dto(rootB, 1), emptyList(), ""))
        }
        rejected {
            threadPage(room, rootA, null, null, 2, ThreadPage(root, listOf(dto(replyA, 3, rootB)), ""))
        }
        rejected {
            threadPage(
                room, rootA, null, null, 2,
                ThreadPage(root, listOf(dto(replyA, 4, rootA), dto(replyA, 3, rootA)), ""),
            )
        }
        rejected {
            threadPage(
                room, rootA, null, null, 2,
                ThreadPage(root, listOf(dto(replyB, 3, rootA), dto(replyA, 4, rootA)), ""),
            )
        }
        rejected {
            threadPage(
                room, rootA, null, "2", 2,
                ThreadPage(root, listOf(dto(replyB, 5, rootA), dto(replyA, 3, rootA)), ""),
            )
        }
        rejected {
            threadPage(
                room, rootA, null, null, 2,
                ThreadPage(root, listOf(dto(replyB, 5, rootA), dto(replyA, 3, rootA)), "5"),
            )
        }
        rejected {
            threadPage(
                room, rootA, null, null, 1,
                ThreadPage(root, listOf(dto(replyB, 5, rootA), dto(replyA, 3, rootA)), ""),
            )
        }
        rejected {
            threadPage(
                room, rootA, null, null, 2,
                ThreadPage(root, emptyList(), "3"),
            )
        }
        rejected {
            threadPage(
                room, rootA, null, null, 2,
                ThreadPage(dto(rootA, 1, threadRootId = rootB), emptyList(), ""),
            )
        }
        rejected {
            threadPage(
                room, rootA, null, null, 2,
                ThreadPage(root, listOf(dto(replyA, 3, rootA)), "03"),
            )
        }
    }
}
