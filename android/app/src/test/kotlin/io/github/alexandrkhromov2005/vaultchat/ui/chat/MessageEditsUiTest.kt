package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.content.ComponentName
import android.content.Context
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedDispatcher
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.click
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import androidx.paging.PagingData
import androidx.paging.compose.collectAsLazyPagingItems
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageEditor
import io.github.alexandrkhromov2005.vaultchat.core.chat.FileKind
import io.github.alexandrkhromov2005.vaultchat.core.chat.StagedFile
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageItem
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
import java.io.File

/** Edited and deleted messages, their menu, and editing in the composer (ADR 0016). */
@RunWith(SharedNativeRobolectricTestRunner::class)
class MessageEditsUiTest {
    private val compose = createComposeRule()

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

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val bob = "00000000-0000-4000-8000-0000000000bb"
    private val roomId = "00000000-0000-4000-8000-000000000001"
    private val now = 1_800_000_000_000_000L
    private val edited = mutableListOf<String>()
    private val deleted = mutableListOf<String>()
    private val reacted = mutableListOf<String>()

    private fun message(sequence: Long, sender: String, text: String = "text $sequence") =
        MessageEntity(roomId, sequence, "m-$sequence", sender, "c-$sequence", text, attachments = "", createdAt = now + sequence)

    private fun show(vararg messages: MessageEntity, deletable: (MessageEntity) -> Boolean = { it.senderId == me }) {
        val rows = messages.reversed().map { ChatRow.Message(MessageItem(it, if (it.senderId == me) "me" else "bob", true)) }
        val pages = MutableStateFlow(PagingData.from<ChatRow>(rows))
        val changes = MessageChanges(
            canEdit = { it.senderId == me && !it.deleted },
            canDelete = { !it.deleted && deletable(it) },
            onEdit = { edited += it.messageId },
            onDelete = { deleted += it.messageId },
        )
        compose.setContent {
            Messages(
                pages.collectAsLazyPagingItems(),
                emptyList(),
                me,
                channel = true,
                onNewestSeen = {},
                onRetry = {},
                onDelete = {},
                onReact = { id, _, _ -> reacted += id },
                changes = changes,
            )
        }
        compose.waitForIdle()
    }

    private fun string(id: Int) = context.getString(id)

    private fun bubble(text: String): SemanticsNode = compose.onNode(hasContentDescription(text, substring = true)).fetchSemanticsNode()

    private fun actions(text: String): List<String> =
        bubble(text).config.getOrElse(SemanticsActions.CustomActions) { emptyList() }.map { it.label }

    private fun longPress(text: String) = compose.onNodeWithText(text, useUnmergedTree = true).performTouchInput { longClick() }

    @Test
    fun aDeletedMessageShowsOnlyThatItWasDeleted() {
        // Stored tombstones have nothing more; the screen does not rely on it.
        val tombstone = message(1, bob, text = "").copy(
            attachments = "00000000-0000-4000-8000-000000000099",
            reactions = "heart:2:1",
            reactionsVersion = 4,
            revision = 1,
            deletedAt = now + 10,
        )
        show(tombstone)

        val label = string(R.string.message_deleted)
        compose.onNodeWithText(label, useUnmergedTree = true).assertExists()
        compose.onNodeWithContentDescription(context.getString(R.string.reaction_count, "Сердце", 2)).assertDoesNotExist()
        assertEquals(emptyList<String>(), actions(label))
        longPress(label)
        compose.onNodeWithContentDescription("Праздник").assertDoesNotExist()
        compose.onNodeWithText(string(R.string.message_delete)).assertDoesNotExist()
    }

    @Test
    fun anEditedMessageSaysSo() {
        show(message(1, bob, text = "fixed").copy(revision = 1, editedAt = now + 10), message(2, bob, text = "plain"))

        compose.onNodeWithText(string(R.string.message_edited), useUnmergedTree = true).assertExists()
        assertEquals(true, bubble("fixed").config[SemanticsProperties.ContentDescription].single().contains(string(R.string.message_edited)))
        assertEquals(false, bubble("plain").config[SemanticsProperties.ContentDescription].single().contains(string(R.string.message_edited)))
    }

    @Test
    fun theUsersOwnMessageOffersEditAndDeleteAndAnotherMembersNeither() {
        show(message(1, me, text = "mine"), message(2, bob, text = "theirs"))

        assertEquals(
            listOf(string(R.string.reaction_add), string(R.string.message_edit), string(R.string.message_delete)),
            actions("mine"),
        )
        assertEquals(listOf(string(R.string.reaction_add)), actions("theirs"))

        longPress("theirs")
        compose.onNodeWithText(string(R.string.message_edit)).assertDoesNotExist()
        compose.onNodeWithText(string(R.string.message_delete)).assertDoesNotExist()
        // The reactions stay in the menu.
        compose.onNodeWithContentDescription("Праздник").performClick()
        assertEquals(listOf("m-2"), reacted)

        longPress("mine")
        compose.onNodeWithText(string(R.string.message_edit)).performClick()
        assertEquals(listOf("m-1"), edited)
    }

    @Test
    fun theOwnerOfAChannelMayDeleteAnotherMembersMessage() {
        show(message(1, bob, text = "theirs"), deletable = { true })

        assertEquals(listOf(string(R.string.reaction_add), string(R.string.message_delete)), actions("theirs"))
    }

    @Test
    fun aDeletionIsConfirmedFirst() {
        show(message(1, me, text = "mine"))

        longPress("mine")
        compose.onNodeWithText(string(R.string.message_delete)).performClick()
        compose.onNodeWithText(string(R.string.message_delete_title)).assertExists()
        compose.onNodeWithText(string(R.string.cancel)).performClick()
        compose.onNodeWithText(string(R.string.message_delete_title)).assertDoesNotExist()
        assertEquals(emptyList<String>(), deleted)

        compose.runOnIdle { bubble("mine").config[SemanticsActions.CustomActions].single { it.label == string(R.string.message_delete) }.action() }
        compose.onNodeWithText(string(R.string.message_delete_title)).assertExists()
        compose.onNodeWithText(string(R.string.message_delete)).performClick()
        assertEquals(listOf("m-1"), deleted)
    }

    @Test
    fun editingReplacesTheDraftUntilItEnds() {
        val editing = mutableStateOf<MessageEditor.Editing?>(null)
        val saved = mutableListOf<String>()
        compose.setContent {
            Composer(
                draft = emptyList(),
                staging = 0,
                readOnly = false,
                stagedFile = { File(it) },
                onAttach = {},
                onDetach = {},
                onSend = { _, done -> done(false) },
                editing = editing.value,
                onSave = { text, done ->
                    saved += text
                    done(false)
                },
                onCancelEdit = { editing.value = null },
            )
        }
        val field = compose.onNode(hasSetTextAction())
        field.performTextInput("a draft")

        compose.runOnIdle { editing.value = MessageEditor.Editing("m-1", 1, revision = 2, current = "sent text", hasFiles = false) }
        compose.onNodeWithText(string(R.string.composer_editing), useUnmergedTree = true).assertExists()
        // The outlined composer keeps a visible label when filled. Check the
        // actual editable text exactly, rather than combining it with the label.
        assertEquals("sent text", fieldText())
        field.assert(hasText(string(R.string.composer_hint)))
        field.performTextReplacement("edited text")
        compose.onNodeWithContentDescription(string(R.string.composer_save)).performClick()
        assertEquals(listOf("edited text"), saved)
        // A failed save keeps the edited text.
        assertEquals("edited text", fieldText())
        field.assert(hasText(string(R.string.composer_hint)))

        compose.onNodeWithContentDescription(string(R.string.composer_editing_cancel)).performClick()
        compose.onNodeWithText(string(R.string.composer_editing), useUnmergedTree = true).assertDoesNotExist()
        assertEquals("a draft", fieldText())
        field.assert(hasText(string(R.string.composer_hint)))
    }

    private fun fieldText(): String =
        compose.onNode(SemanticsMatcher.keyIsDefined(SemanticsProperties.EditableText)).fetchSemanticsNode()
            .config[SemanticsProperties.EditableText].text

    private fun composer(
        editing: MutableState<MessageEditor.Editing?>,
        onSend: (String, (Boolean) -> Unit) -> Unit = { _, done -> done(false) },
    ) {
        compose.setContent {
            Composer(
                draft = emptyList(),
                staging = 0,
                readOnly = false,
                stagedFile = { File(it) },
                onAttach = {},
                onDetach = {},
                onSend = onSend,
                editing = editing.value,
                onSave = { _, done -> done(false) },
                onCancelEdit = { editing.value = null },
            )
        }
    }

    @Test
    fun pendingAndFailedLocalQueueAreAnnouncedAndRetryKeepsTheDraft() {
        val editing = mutableStateOf<MessageEditor.Editing?>(null)
        var queued: ((Boolean) -> Unit)? = null
        val sends = mutableListOf<String>()
        composer(editing, onSend = { text, done -> sends += text; queued = done })
        val send = compose.onNodeWithContentDescription(string(R.string.composer_send))
        send.assertIsNotEnabled()
        compose.onNode(hasSetTextAction()).performTextInput("hello")
        send.assertIsEnabled().performClick()
        send.assertIsNotEnabled()
        compose.onNodeWithText(string(R.string.composer_queuing))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
        compose.onNode(hasSetTextAction()).assert(SemanticsMatcher.expectValue(SemanticsProperties.IsEditable, true))
        compose.runOnIdle { queued!!(false) }
        assertEquals("hello", fieldText())
        send.assertIsEnabled()
        compose.onNodeWithText(string(R.string.composer_queue_failed))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
        compose.onNodeWithText(string(R.string.composer_queuing)).assertDoesNotExist()
        send.performClick()
        compose.onNodeWithText(string(R.string.composer_queue_failed)).assertDoesNotExist()
        compose.runOnIdle { queued!!(true) }
        assertEquals(listOf("hello", "hello"), sends)
        assertEquals("", fieldText())
        send.assertIsNotEnabled()
    }

    @Test
    fun stagingIsAnnouncedAndACompletedAttachmentAloneCanBeQueued() {
        val staging = mutableStateOf(1)
        val files = mutableStateOf<List<StagedFile>>(emptyList())
        compose.setContent {
            Composer(
                draft = files.value,
                staging = staging.value,
                readOnly = false,
                stagedFile = { File(it) },
                onAttach = {},
                onDetach = { id -> files.value = files.value.filterNot { it.staged == id } },
                onSend = { _, done -> done(false) },
            )
        }
        val send = compose.onNodeWithContentDescription(string(R.string.composer_send))
        send.assertIsNotEnabled()
        compose.onNodeWithText(string(R.string.composer_staging))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
        compose.runOnIdle {
            files.value = listOf(StagedFile("synthetic-file", "synthetic.txt", FileKind.TEXT, 7L))
            staging.value = 0
        }
        assertEquals("", fieldText())
        send.assertIsEnabled()
        compose.onNodeWithText(string(R.string.composer_staging)).assertDoesNotExist()
        compose.onNodeWithContentDescription(context.getString(R.string.composer_remove_file, "synthetic.txt")).performClick()
        send.assertIsNotEnabled()
    }

    @Test
    fun adjacentAttachmentRemovalTargetsHave48dpLayoutAndTouchTheCorrectDraft() {
        val first = StagedFile("a", "a.txt", FileKind.TEXT, 7L)
        val second = StagedFile("b", "b.txt", FileKind.TEXT, 7L)
        val files = mutableStateOf(listOf(first, second))
        val removed = mutableListOf<String>()
        compose.setContent {
            DraftFiles(files.value, 0, { File(it) }) { id ->
                removed += id
                files.value = files.value.filterNot { it.staged == id }
            }
        }
        val removeFirst = compose.onNodeWithContentDescription(context.getString(R.string.composer_remove_file, "a.txt"))
        val removeSecond = compose.onNodeWithContentDescription(context.getString(R.string.composer_remove_file, "b.txt"))
        val a = removeFirst.getUnclippedBoundsInRoot()
        val b = removeSecond.getUnclippedBoundsInRoot()
        assertTrue("first target $a", a.right - a.left >= 48.dp && a.bottom - a.top >= 48.dp)
        assertTrue("second target $b", b.right - b.left >= 48.dp && b.bottom - b.top >= 48.dp)
        assertTrue("neighboring targets must not overlap", a.right <= b.left)
        // Tap near the edge of the allocated target, not the small visual badge.
        removeFirst.performTouchInput { click(Offset(2f, center.y)) }
        compose.runOnIdle { assertEquals(listOf("a"), removed) }
        removeFirst.assertDoesNotExist()
        removeSecond.assertExists()
    }

    /**
     * A send is queued asynchronously. If editing starts before the queue
     * answers, the text being sent is put aside as the draft; once queued it
     * must not come back when editing ends, ready to be sent twice.
     */
    @Test
    fun aMessageQueuedWhileEditingStartsDoesNotComeBackAsADraft() {
        val editing = mutableStateOf<MessageEditor.Editing?>(null)
        var queued: ((Boolean) -> Unit)? = null
        composer(editing, onSend = { _, done -> queued = done })
        compose.onNode(hasSetTextAction()).performTextInput("hello")
        compose.onNodeWithContentDescription(string(R.string.composer_send)).performClick()

        // "Изменить" from a message's menu before the queue answered.
        compose.runOnIdle { editing.value = MessageEditor.Editing("m-1", 1, revision = 0, current = "old text", hasFiles = false) }
        compose.waitForIdle()
        compose.runOnIdle { queued!!(true) }
        compose.waitForIdle()
        assertEquals("old text", fieldText())
        compose.onNodeWithContentDescription(string(R.string.composer_editing_cancel)).performClick()
        compose.waitForIdle()

        assertEquals("the queued text must not return as a draft", "", fieldText())
    }

    /** The queue's answer clears the text that was sent, not an edited message's text that reads the same. */
    @Test
    fun aQueuedSendLeavesTheEditedTextAlone() {
        val editing = mutableStateOf<MessageEditor.Editing?>(null)
        var queued: ((Boolean) -> Unit)? = null
        composer(editing, onSend = { _, done -> queued = done })
        compose.onNode(hasSetTextAction()).performTextInput("hello")
        compose.onNodeWithContentDescription(string(R.string.composer_send)).performClick()

        compose.runOnIdle { editing.value = MessageEditor.Editing("m-1", 1, revision = 0, current = "hello", hasFiles = false) }
        compose.waitForIdle()
        compose.runOnIdle { queued!!(true) }
        compose.waitForIdle()
        assertEquals("hello", fieldText())
        compose.onNodeWithContentDescription(string(R.string.composer_editing_cancel)).performClick()
        compose.waitForIdle()

        assertEquals("", fieldText())
    }

    /** A send that was not queued keeps its text as the draft, editing or not. */
    @Test
    fun aMessageNotQueuedWhileEditingComesBackAsTheDraft() {
        val editing = mutableStateOf<MessageEditor.Editing?>(null)
        var queued: ((Boolean) -> Unit)? = null
        composer(editing, onSend = { _, done -> queued = done })
        compose.onNode(hasSetTextAction()).performTextInput("hello")
        compose.onNodeWithContentDescription(string(R.string.composer_send)).performClick()

        compose.runOnIdle { editing.value = MessageEditor.Editing("m-1", 1, revision = 0, current = "old text", hasFiles = false) }
        compose.waitForIdle()
        compose.runOnIdle { queued!!(false) }
        compose.waitForIdle()
        compose.onNodeWithText(string(R.string.composer_queue_failed)).assertDoesNotExist()
        compose.onNodeWithContentDescription(string(R.string.composer_editing_cancel)).performClick()
        compose.waitForIdle()

        assertEquals("hello", fieldText())
        compose.onNodeWithText(string(R.string.composer_queue_failed)).assertExists()
    }

    /** "Изменить" takes the user, and TalkBack, to the field with the text to change. */
    @Test
    fun editingMovesFocusToTheField() {
        val editing = mutableStateOf<MessageEditor.Editing?>(null)
        composer(editing)
        compose.runOnIdle { editing.value = MessageEditor.Editing("m-1", 1, revision = 0, current = "old text", hasFiles = false) }
        compose.waitForIdle()

        compose.onNode(hasSetTextAction()).assertIsFocused()
    }

    /** The banner says that the field now edits a sent message, and says it again when that message changes. */
    @Test
    fun theEditingBannerIsAnnounced() {
        val editing = mutableStateOf<MessageEditor.Editing?>(null)
        composer(editing)
        compose.runOnIdle { editing.value = MessageEditor.Editing("m-1", 1, revision = 0, current = "old text", hasFiles = false) }
        compose.waitForIdle()

        compose.onNodeWithText(string(R.string.composer_editing))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
            .assert(hasText("old text"))
    }

    /**
     * While a save is under way its outcome is unknown, so the banner cannot
     * cancel editing and the text cannot change: a failure keeps exactly the
     * text that was saved.
     */
    @Test
    fun aSaveUnderWayCanNeitherBeCancelledNorRetyped() {
        val editing = mutableStateOf<MessageEditor.Editing?>(
            MessageEditor.Editing("m-1", 1, revision = 0, current = "old text", hasFiles = false, saving = true),
        )
        composer(editing)
        compose.waitForIdle()

        compose.onNodeWithContentDescription(string(R.string.composer_editing_cancel)).assertIsNotEnabled()
        compose.onNodeWithText(string(R.string.composer_saving))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
        compose.onNode(SemanticsMatcher.keyIsDefined(SemanticsProperties.EditableText))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.IsEditable, false))
        assertEquals("m-1", editing.value?.messageId)
        assertEquals("old text", fieldText())
    }

    /**
     * Back cancels editing, except during a save: then the composer leaves
     * Back to the screen's navigation, which closes the conversation like the
     * arrow in the top bar. Its ViewModel goes, and the save is cancelled with
     * it (MessageEditorTest.aSaveCancelledWithItsScreenSaysNothing).
     */
    @Test
    fun backDuringASaveLeavesTheScreen() {
        val editing = mutableStateOf<MessageEditor.Editing?>(
            MessageEditor.Editing("m-1", 1, revision = 0, current = "old text", hasFiles = false, saving = true),
        )
        var left = 0
        var back: OnBackPressedDispatcher? = null
        compose.setContent {
            back = LocalOnBackPressedDispatcherOwner.current?.onBackPressedDispatcher
            // The navigation's handler, registered before the screen's content.
            BackHandler { left++ }
            Composer(
                draft = emptyList(),
                staging = 0,
                readOnly = false,
                stagedFile = { File(it) },
                onAttach = {},
                onDetach = {},
                onSend = { _, done -> done(false) },
                editing = editing.value,
                onSave = { _, done -> done(false) },
                onCancelEdit = { editing.value = null },
            )
        }
        compose.waitForIdle()

        compose.runOnIdle { back!!.onBackPressed() }
        compose.waitForIdle()
        assertEquals("Back during a save was swallowed instead of leaving the screen", 1, left)
        assertEquals("m-1", editing.value?.messageId)

        // Once the save is answered and editing stays, Back cancels it again.
        compose.runOnIdle { editing.value = editing.value!!.copy(saving = false) }
        compose.waitForIdle()
        compose.runOnIdle { back!!.onBackPressed() }
        compose.waitForIdle()
        assertEquals(1, left)
        assertEquals(null, editing.value)
    }
}
