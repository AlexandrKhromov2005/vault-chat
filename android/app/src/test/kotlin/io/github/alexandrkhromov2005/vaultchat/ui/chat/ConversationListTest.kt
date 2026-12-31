package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.content.ComponentName
import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.unit.toSize
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.paging.PagingData
import androidx.paging.compose.collectAsLazyPagingItems
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageItem
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.OutgoingEntity
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * The hand-over of an own message from the outgoing queue to the stored
 * history. The two are read by separate observers, so the screen sees them
 * change one after the other; the message must stay on screen exactly once.
 */
@RunWith(SharedNativeRobolectricTestRunner::class)
class ConversationListTest {
    private val compose = createComposeRule()

    // The app declares no activity to host the content in; the test
    // registers one rather than ship an exported activity in debug builds.
    @get:Rule
    val rules: RuleChain = RuleChain.outerRule { base, _ ->
        object : Statement() {
            override fun evaluate() {
                val context = ApplicationProvider.getApplicationContext<Context>()
                shadowOf(context.packageManager).addActivityIfNotPresent(ComponentName(context, ComponentActivity::class.java))
                base.evaluate()
            }
        }
    }.around(compose)

    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val bob = "00000000-0000-4000-8000-0000000000bb"
    private val roomId = "00000000-0000-4000-8000-000000000001"
    private val now = 1_800_000_000_000_000L

    private val pages = MutableStateFlow(PagingData.from(listOf<ChatRow>(stored(4, bob, "cid-4", "earlier"))))
    private val queue = MutableStateFlow(listOf(outgoing("cid-5", "handoff", OutgoingEntity.QUEUED)))

    private fun stored(sequence: Long, sender: String, cid: String, text: String): ChatRow =
        ChatRow.Message(
            MessageItem(
                MessageEntity(roomId, sequence, "m-$sequence", sender, cid, text, attachments = "", createdAt = now + sequence),
                senderName = "bob",
                senderKnown = true,
            ),
        )

    private fun outgoing(cid: String, text: String, state: String, sequence: Long? = null, error: String? = null) =
        OutgoingEntity(cid, roomId, me, position = 1, text = text, createdAt = now + 5, state = state, sequence = sequence, error = error)

    /** Bob's messages 1..[count], newest first, under [extra]. */
    private fun history(count: Int, extra: ChatRow? = null): PagingData<ChatRow> =
        PagingData.from(listOfNotNull(extra) + (count downTo 1).map { stored(it.toLong(), bob, "cid-$it", "line $it.") })

    private fun show(
        direction: LayoutDirection = LayoutDirection.Ltr,
        fontScale: Float? = null,
        onNewestSeen: () -> Unit = {},
    ) {
        compose.setContent {
            val rows = pages.collectAsLazyPagingItems()
            // As the screen's model reads the queue.
            val outgoing by remember { queue.handedOver { 0L } }.collectAsState(emptyList())
            val density = LocalDensity.current
            CompositionLocalProvider(
                LocalLayoutDirection provides direction,
                LocalDensity provides Density(density.density, fontScale ?: density.fontScale),
            ) {
                Messages(rows, outgoing, me, channel = false, onNewestSeen = onNewestSeen, onRetry = {}, onDelete = {})
            }
        }
        compose.waitForIdle()
    }

    private fun shown(text: String): Int =
        compose.onAllNodes(hasContentDescription(text, substring = true)).fetchSemanticsNodes().size

    // Not clipped to the list, unlike boundsInRoot.
    private fun bounds(text: String): Rect =
        compose.onNode(hasContentDescription(text, substring = true)).fetchSemanticsNode().let { Rect(it.positionInRoot, it.size.toSize()) }

    private fun SemanticsNode.onScreen() = Rect(positionOnScreen, size.toSize())

    private fun listBounds(): Rect = compose.onNode(hasScrollToIndexAction()).fetchSemanticsNode().boundsInRoot

    @Test
    fun everyStoredMessageHasAConsoleSender() {
        pages.value = PagingData.from(listOf(stored(4, bob, "cid-4", "earlier")))
        show()

        compose.onNode(hasContentDescription("<bob>", substring = true)).assertExists()
    }

    @Test
    fun messageThatLeavesTheQueueBeforeTheHistoryShowsItStaysOnScreen() {
        show()
        assertEquals(1, shown("handoff"))

        // The queue's observer sees the transaction first.
        queue.value = emptyList()
        compose.waitForIdle()
        assertEquals("shown while the history reloads", 1, shown("handoff"))

        pages.value = PagingData.from(listOf(stored(5, me, "cid-5", "handoff"), stored(4, bob, "cid-4", "earlier")))
        compose.waitForIdle()
        assertEquals(1, shown("handoff"))
    }

    @Test
    fun messageThatReachesTheHistoryBeforeTheQueueClearsIsShownOnce() {
        queue.value = listOf(outgoing("cid-5", "handoff", OutgoingEntity.SENT, sequence = 5))
        show()

        // The history's observer sees the transaction first.
        pages.value = PagingData.from(listOf(stored(5, me, "cid-5", "handoff"), stored(4, bob, "cid-4", "earlier")))
        compose.waitForIdle()
        assertEquals("shown once while the queue catches up", 1, shown("handoff"))

        queue.value = emptyList()
        compose.waitForIdle()
        assertEquals(1, shown("handoff"))
    }

    @Test
    fun rejectedTextNextToTheStoredMessageWithItsKeyIsShownBesideIt() {
        // The server's 409: the key holds another text, which is shown as stored.
        queue.value = listOf(outgoing("cid-5", "rejected", OutgoingEntity.FAILED))
        pages.value = PagingData.from(listOf(stored(5, me, "cid-5", "accepted"), stored(4, bob, "cid-4", "earlier")))
        show()

        assertEquals(1, shown("rejected"))
        assertEquals(1, shown("accepted"))
    }

    @Test
    fun ownMessagesThatShareAKeyAreAllShown() {
        // A server that breaks the key's uniqueness must not break the list's.
        pages.value = PagingData.from(listOf(stored(6, me, "cid-5", "twice"), stored(5, me, "cid-5", "twice")))
        show()

        assertEquals(2, shown("twice"))
        assertEquals(1, shown("handoff"))
    }

    @Test
    fun failedRowThatSyncResolvesStaysUntilItsCopyLoads() {
        // The server stored it after all, though its answer was invalid.
        queue.value = listOf(outgoing("cid-5", "handoff", OutgoingEntity.FAILED, error = OutgoingEntity.ERROR_INVALID))
        show()

        queue.value = emptyList()
        compose.waitForIdle()
        assertEquals("shown while the history reloads", 1, shown("handoff"))
    }

    @Test
    fun newMessageIsFollowedWhileAFailedRowIsBelowTheView() {
        queue.value = listOf(outgoing("cid-f", "failed row", OutgoingEntity.FAILED, error = OutgoingEntity.ERROR_NO_ACCESS))
        pages.value = history(30)
        show()
        // The newest stored message at the bottom edge, the failed row below it.
        compose.onNode(hasScrollToIndexAction()).performScrollToIndex(1)
        compose.waitForIdle()

        pages.value = history(30, stored(31, bob, "cid-31", "fresh"))
        compose.waitForIdle()
        assertTrue("fully in view", bounds("fresh").bottom <= listBounds().bottom)
    }

    @Test
    fun longHistoryOffersLocalJumpAndKeepsReaderPositionBeforeActivation() {
        queue.value = emptyList()
        pages.value = history(50)
        var seen = 0
        show { seen++ }

        val list = compose.onNodeWithTag(HISTORY_LIST_TAG)
        val jump = compose.onNodeWithTag(HISTORY_JUMP_TAG)
        jump.assertDoesNotExist()
        list.performScrollToIndex(35)
        compose.waitForIdle()
        jump.assertExists()
        val before = compose.runOnIdle { seen }
        val anchor = bounds("line 15.")
        pages.value = history(50, stored(51, bob, "cid-51", "fresh"))
        compose.waitForIdle()
        assertTrue("new message should not displace historical anchor", kotlin.math.abs(bounds("line 15.").bottom - anchor.bottom) <= 2f)
        assertEquals("reading old history does not mark new message read", before, compose.runOnIdle { seen })
        assertEquals(0, shown("fresh"))

        val context = ApplicationProvider.getApplicationContext<Context>()
        val labeled = compose.onNodeWithContentDescription(context.getString(R.string.history_jump_down_description))
        val target = labeled.getUnclippedBoundsInRoot()
        assertTrue("target $target", target.right - target.left >= 48.dp && target.bottom - target.top >= 48.dp)
        val viewport = compose.onNodeWithTag(HISTORY_VIEWPORT_TAG).getUnclippedBoundsInRoot()
        assertTrue("target stays inside history viewport", target.left >= viewport.left && target.right <= viewport.right &&
            target.top >= viewport.top && target.bottom <= viewport.bottom)

        labeled.performClick()
        compose.waitForIdle()
        jump.assertDoesNotExist()
        assertTrue("last message is in view", bounds("fresh").bottom <= listBounds().bottom)
        val afterJump = compose.runOnIdle { seen }
        assertEquals("same existing latest-visible read callback", before + 1, afterJump)

        // Ordinary scroll to the same position is the baseline operation.
        list.performScrollToIndex(35)
        compose.waitForIdle()
        val beforeManual = compose.runOnIdle { seen }
        list.performScrollToIndex(0)
        compose.waitForIdle()
        assertEquals("manual return has the same existing read callback", beforeManual + 1, compose.runOnIdle { seen })
        jump.assertDoesNotExist()
    }

    /** The rail is reserved whether the action is visible or not. */
    private fun checkHistoryRail(direction: LayoutDirection, fontScale: Float, expectRail: Boolean, medium: Boolean = true) {
        queue.value = emptyList()
        pages.value = history(50)
        var seen = 0
        show(direction, fontScale) { seen++ }
        val viewport = compose.onNodeWithTag(HISTORY_VIEWPORT_TAG)
        val list = compose.onNodeWithTag(HISTORY_LIST_TAG)
        val jump = compose.onNodeWithTag(HISTORY_JUMP_TAG)
        val frame = viewport.getUnclippedBoundsInRoot()
        val before = list.getUnclippedBoundsInRoot()
        if (medium) assertTrue("medium history width required", frame.right - frame.left >= 600.dp)
        else assertTrue("compact history width required", frame.right - frame.left < 600.dp)
        jump.assertDoesNotExist()
        list.performScrollToIndex(35)
        compose.waitForIdle()
        jump.assertExists()
        assertEquals("list must not resize when action appears", before, list.getUnclippedBoundsInRoot())
        assertEquals(frame, viewport.getUnclippedBoundsInRoot())
        val target = jump.getUnclippedBoundsInRoot()
        assertTrue("target $target", target.right - target.left >= 48.dp && target.bottom - target.top >= 48.dp)
        assertTrue("target inside history viewport", target.left >= frame.left && target.right <= frame.right &&
            target.top >= frame.top && target.bottom <= frame.bottom)
        if (expectRail) {
            assertTrue("rail disjoint from all message content", if (direction == LayoutDirection.Ltr) {
                target.left >= before.right
            } else {
                target.right <= before.left
            })
            assertTrue("rail has a readable history area", before.right - before.left >= (frame.right - frame.left) * 0.75f)
        } else {
            assertEquals("existing floating layout keeps full-width history", frame, before)
            assertTrue("old floating target is within list", target.left >= before.left && target.right <= before.right)
        }
        val readBefore = compose.runOnIdle { seen }
        val anchor = bounds("line 15.")
        pages.value = history(50, stored(51, bob, "cid-51", "fresh"))
        compose.waitForIdle()
        assertTrue("rail must preserve historical anchor", kotlin.math.abs(bounds("line 15.").bottom - anchor.bottom) <= 2f)
        assertEquals(readBefore, compose.runOnIdle { seen })
        assertEquals(0, shown("fresh"))
        jump.performClick()
        compose.waitForIdle()
        jump.assertDoesNotExist()
        assertEquals("list must not resize when action disappears", before, list.getUnclippedBoundsInRoot())
        assertTrue("newest visible after jump", bounds("fresh").bottom <= listBounds().bottom)
        assertEquals(readBefore + 1, compose.runOnIdle { seen })
    }

    @Test
    @Config(qualifiers = "w800dp-h1200dp")
    fun mediumHistoryReservesDisjointRailAndStableViewportLtr() =
        checkHistoryRail(LayoutDirection.Ltr, 1f, expectRail = true)

    @Test
    @Config(qualifiers = "w800dp-h1200dp")
    fun mediumHistoryReservesDisjointRailAtRtlEnd() =
        checkHistoryRail(LayoutDirection.Rtl, 1f, expectRail = true)

    @Test
    @Config(qualifiers = "w600dp-h900dp")
    fun mediumHistoryFallsBackWhenLargeFontRailCannotFit() =
        checkHistoryRail(LayoutDirection.Ltr, 2f, expectRail = false)

    @Test
    @Config(qualifiers = "w360dp-h800dp")
    fun compactHistoryRetainsPreviousFloatingLayout() =
        checkHistoryRail(LayoutDirection.Ltr, 1f, expectRail = false, medium = false)

    @Test
    fun focusedJumpReturnsInputFocusToHistoryAndEmptyHistoryHasNoAction() {
        queue.value = emptyList()
        pages.value = history(50)
        show()
        val list = compose.onNodeWithTag(HISTORY_LIST_TAG)
        val jump = compose.onNodeWithTag(HISTORY_JUMP_TAG)
        list.performScrollToIndex(35)
        compose.waitForIdle()
        jump.performSemanticsAction(SemanticsActions.RequestFocus) { it.invoke() }
        jump.assertIsFocused()
        jump.performClick()
        compose.waitForIdle()
        jump.assertDoesNotExist()
        list.assertIsFocused()

        pages.value = PagingData.from(emptyList<ChatRow>())
        compose.waitForIdle()
        jump.assertDoesNotExist()
        list.assertDoesNotExist()
    }

    @Test
    fun menuOpensBesideTheWholeBubble() {
        queue.value = listOf(outgoing("cid-5", "handoff", OutgoingEntity.FAILED, error = OutgoingEntity.ERROR_NO_ACCESS))
        show()
        val bubble = compose.onNode(hasContentDescription("handoff", substring = true)).fetchSemanticsNode().onScreen()
        compose.onNode(hasContentDescription("handoff", substring = true)).performClick()
        compose.waitForIdle()
        val retry = ApplicationProvider.getApplicationContext<Context>().getString(R.string.message_retry)
        compose.onNodeWithText(retry).fetchSemanticsNode()
        // The popup is a window of its own, smaller than the screen's; it may open above or below the bubble.
        val menu = compose.onAllNodes(isRoot()).fetchSemanticsNodes().map { it.onScreen() }.minBy { it.width * it.height }
        assertTrue("$menu overlaps $bubble", menu.bottom <= bubble.top || menu.top >= bubble.bottom)
        assertTrue("$menu not at an edge of $bubble", menu.left == bubble.left || menu.right == bubble.right)
    }
}
