package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.content.ComponentName
import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.paging.PagingData
import androidx.paging.compose.collectAsLazyPagingItems
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.R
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

/** The reactions under a stored message, and choosing one. */
@RunWith(SharedNativeRobolectricTestRunner::class)
class MessageReactionsTest {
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
    private val reacted = mutableListOf<Triple<String, String, Boolean>>()

    private fun show(reactions: String, offered: Boolean = true) {
        val message = MessageEntity(roomId, 1, "m-1", bob, "cid-1", "hello", attachments = "", createdAt = now, reactions = reactions, reactionsVersion = 3)
        val pages = MutableStateFlow(PagingData.from(listOf<ChatRow>(ChatRow.Message(MessageItem(message, "bob", true)))))
        compose.setContent {
            Messages(
                pages.collectAsLazyPagingItems(),
                emptyList(),
                me,
                channel = true,
                onNewestSeen = {},
                onRetry = {},
                onDelete = {},
                onReact = if (offered) { id, key, on -> reacted += Triple(id, key, on) } else null,
            )
        }
        compose.waitForIdle()
    }

    private fun chip(label: String, count: Int) =
        compose.onNodeWithContentDescription(context.getString(R.string.reaction_count, label, count))

    private fun bubble(): SemanticsNode = compose.onNode(hasContentDescription("hello", substring = true)).fetchSemanticsNode()

    private fun actions(): List<String> = bubble().config.getOrElse(SemanticsActions.CustomActions) { emptyList() }.map { it.label }

    @Test
    fun theReactionsOfAMessageAreShownWithTheUsersOwnSelected() {
        show("heart:2:1,fire:1:0")

        chip("Сердце", 2).assert(SemanticsMatcher.expectValue(SemanticsProperties.ToggleableState, ToggleableState.On))
        chip("Огонь", 1).assert(SemanticsMatcher.expectValue(SemanticsProperties.ToggleableState, ToggleableState.Off))
    }

    @Test
    fun tappingAReactionTogglesTheUsersOwn() {
        show("heart:2:1,fire:1:0")

        chip("Сердце", 2).performClick()
        chip("Огонь", 1).performClick()

        assertEquals(listOf(Triple("m-1", "heart", false), Triple("m-1", "fire", true)), reacted)
    }

    @Test
    fun thePickerOffersTheWholeSetAndTogglesTheChosenReaction() {
        show("heart:2:1")
        val react = context.getString(R.string.reaction_add)
        assertEquals(listOf(react), actions())

        compose.runOnIdle { bubble().config[SemanticsActions.CustomActions].single().action() }
        for (label in listOf("Нравится", "Не нравится", "Сердце", "Смешно", "Удивительно", "Грустно", "Огонь", "Праздник")) {
            compose.onNodeWithContentDescription(label).assertExists()
        }
        compose.onNodeWithContentDescription("Праздник").performClick()
        compose.runOnIdle { bubble().config[SemanticsActions.CustomActions].single().action() }
        compose.onNodeWithContentDescription("Сердце").performClick()

        assertEquals(listOf(Triple("m-1", "party", true), Triple("m-1", "heart", false)), reacted)
        compose.onNodeWithContentDescription("Праздник").assertDoesNotExist()
    }

    @Test
    fun aLongPressOnTheMessageOpensThePickerAndATapDoesNot() {
        show("")
        val text = compose.onNodeWithText("hello", useUnmergedTree = true)

        text.performClick()
        compose.onNodeWithContentDescription("Праздник").assertDoesNotExist()
        text.performTouchInput { longClick() }
        compose.onNodeWithContentDescription("Праздник").performClick()

        assertEquals(listOf(Triple("m-1", "party", true)), reacted)
    }

    @Test
    fun whereReactionsAreNotOfferedTheyCannotBeChanged() {
        show("laugh:1:0", offered = false)

        chip("Смешно", 1).assert(SemanticsMatcher.keyNotDefined(SemanticsActions.OnClick))
        compose.onNodeWithText("hello", useUnmergedTree = true).performTouchInput { longClick() }

        compose.onNodeWithContentDescription("Праздник").assertDoesNotExist()
        assertTrue(actions().isEmpty())
    }
}
