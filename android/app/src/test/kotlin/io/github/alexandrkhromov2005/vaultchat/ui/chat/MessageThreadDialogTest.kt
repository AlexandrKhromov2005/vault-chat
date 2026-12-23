package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.content.ComponentName
import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageThreads
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.ui.theme.VaultChatTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import org.robolectric.Shadows.shadowOf

@RunWith(SharedNativeRobolectricTestRunner::class)
class MessageThreadDialogTest {
    private val compose = createComposeRule()
    private val context = ApplicationProvider.getApplicationContext<Context>()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule { base, _ ->
        object : Statement() {
            override fun evaluate() {
                shadowOf(context.packageManager).addActivityIfNotPresent(ComponentName(context, ComponentActivity::class.java))
                base.evaluate()
            }
        }
    }.around(compose)

    private val room = "00000000-0000-4000-8000-000000000001"
    private val rootId = "00000000-0000-4000-8000-000000000010"
    private val replyId = "00000000-0000-4000-8000-000000000011"
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val peer = "00000000-0000-4000-8000-0000000000bb"
    private val micros = 1793102400123456L

    private fun message(
        sequence: Long,
        messageId: String = "$room-$sequence",
        text: String = "text $sequence",
        threadRootId: String? = null,
        replyCount: Long = 0,
        lastReplySequence: Long? = null,
        lastReplyAt: Long? = null,
        deletedAt: Long? = null,
        revision: Long = 0,
    ) = MessageEntity(
        roomId = room,
        sequence = sequence,
        messageId = messageId,
        senderId = peer,
        clientMessageId = "c-$room-$sequence",
        text = text,
        attachments = "",
        createdAt = micros,
        threadRootId = threadRootId,
        replyCount = replyCount,
        lastReplySequence = lastReplySequence,
        lastReplyAt = lastReplyAt,
        deletedAt = deletedAt,
        revision = revision,
    )

    private fun show(
        state: MessageThreads.State,
        onComposerChange: (String) -> Unit = {},
        onSend: () -> Unit = {},
        onRetrySend: () -> Unit = {},
    ) {
        compose.setContent {
            VaultChatTheme {
                MessageThreadDialog(
                    state = state,
                    me = me,
                    onDismiss = {},
                    onLoadOlder = {},
                    onRetry = {},
                    onComposerChange = onComposerChange,
                    onSend = onSend,
                    onRetrySend = onRetrySend,
                )
            }
        }
        compose.waitForIdle()
    }

    @Test
    fun deletedRootHidesOldTextAndDisablesSendWhileRepliesStayVisible() {
        val oldRootText = "old root text"
        val replyText = "visible reply text"
        val root = message(
            sequence = 1,
            messageId = rootId,
            text = oldRootText,
            replyCount = 1,
            lastReplySequence = 2,
            lastReplyAt = micros,
            deletedAt = micros,
            revision = 2,
        )
        val reply = message(sequence = 2, messageId = replyId, text = replyText, threadRootId = rootId)
        show(
            MessageThreads.State(
                roomId = room,
                rootId = rootId,
                root = root,
                replies = listOf(reply),
                plain = true,
            ),
        )

        compose.onNodeWithTag(THREAD_DIALOG_TAG).assertIsDisplayed()
        compose.onNodeWithTag(threadMessageTag(rootId), useUnmergedTree = true).assertExists()
        compose.onNodeWithTag(threadMessageTag(replyId), useUnmergedTree = true).assertExists()
        compose.onNodeWithText(oldRootText).assertDoesNotExist()
        assertTrue(
            "deleted-root marker is missing",
            compose.onAllNodesWithText(context.getString(R.string.thread_message_deleted)).fetchSemanticsNodes().isNotEmpty(),
        )
        compose.onNodeWithText(replyText).assertIsDisplayed()
        compose.onNodeWithTag(THREAD_COMPOSER_TAG).assertIsNotEnabled()
        compose.onNodeWithTag(THREAD_SEND_TAG).assertIsNotEnabled()
    }

    @Test
    fun plainRootComposerSendsOneCallback() {
        var sends = 0
        show(
            MessageThreads.State(
                roomId = room,
                rootId = rootId,
                root = message(sequence = 1, messageId = rootId),
                plain = true,
                composer = "reply text",
            ),
            onSend = { sends++ },
        )

        compose.onNodeWithTag(THREAD_SEND_TAG).assertIsEnabled().performClick()
        compose.waitForIdle()
        assertEquals(1, sends)
    }
}
