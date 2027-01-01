package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.content.ComponentName
import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.SoftwareKeyboardController
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsFocused
import androidx.compose.ui.test.assertIsNotFocused
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomListItem
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import org.robolectric.Shadows.shadowOf

@RunWith(SharedNativeRobolectricTestRunner::class)
class RoomListFilterTest {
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

    private fun session(server: String, user: String) =
        SessionState.SignedIn(ServerAddress.parse(server, allowLocalCleartext = false), user, user)

    private fun room(id: String, kind: String, name: String?, peer: String? = null) = RoomListItem(
        room = RoomEntity(id, kind, name, null, true, 0, if (kind == RoomEntity.DIRECT) "peer-id" else null, null, 0),
        peerName = peer, lastText = "Секретный текст", lastSenderId = "peer-id", lastAttachments = null,
        lastCreatedAt = null, unread = 0, unreadMore = false,
        pendingText = null, pendingState = null, pendingCreatedAt = null,
    )

    private val channel = room("room-channel", RoomEntity.CHANNEL, "Проект Й")
    private val direct = room("room-direct", RoomEntity.DIRECT, "hidden alias", "Собеседник")
    private var account by mutableStateOf(session("https://example.invalid", "synthetic-user"))
    private var rooms by mutableStateOf(listOf(channel, direct))
    private var presentation by mutableStateOf(RoomsPresentation.CONTENT)
    private var refreshed = 0
    private val opened = mutableListOf<String>()

    private fun show(keyboard: SoftwareKeyboardController? = null) {
        compose.setContent {
            CompositionLocalProvider(LocalSoftwareKeyboardController provides (keyboard ?: LocalSoftwareKeyboardController.current)) {
                var query by rememberRoomListFilter(account)
                Column(Modifier.fillMaxSize()) {
                    RoomListContent(rooms, presentation, "synthetic-user", query, { query = it }, { opened += it }, { refreshed++ })
                }
            }
        }
    }

    private fun query(value: String) {
        compose.onNodeWithTag("rooms-filter").performTextReplacement(value)
        compose.waitForIdle()
    }

    @Test
    fun filtersOnlyDisplayedTitlesLocallyAndKeepsExactRoomNavigation() {
        show()
        query("  ПРОЕКТ И\u0306  ")
        compose.onNodeWithText("# Проект Й").assertIsDisplayed()
        compose.onNodeWithText("Собеседник").assertDoesNotExist()
        query("СОБЕСЕД")
        compose.onNodeWithText("Собеседник").assertIsDisplayed().performClick()
        compose.onNodeWithText("# Проект Й").assertDoesNotExist()
        query("Секретный текст")
        compose.onNodeWithText("Чаты не найдены. Очистите поиск по списку.").assertIsDisplayed()
        query("hidden alias")
        compose.onNodeWithText("Чаты не найдены. Очистите поиск по списку.").assertIsDisplayed()
        compose.runOnIdle {
            assertEquals(listOf("room-direct"), opened)
            assertEquals(0, refreshed)
        }
    }

    @Test
    fun directFallbackAndRefreshUseTheSameDisplayedNameAndFilter() {
        show()
        query("собесед")
        compose.onNodeWithText("Собеседник").assertIsDisplayed()
        compose.runOnIdle { rooms = listOf(channel, direct.copy(peerName = null)) }
        compose.onNodeWithText("Чаты не найдены. Очистите поиск по списку.").assertIsDisplayed()
        query("личный диалог")
        compose.onNodeWithText("Личный диалог").assertIsDisplayed()
        compose.runOnIdle { assertEquals(0, refreshed) }
    }

    @Test
    fun loadingUnavailableAndEmptyRemainDistinctFromNoMatch() {
        show()
        query("нет такого")
        compose.onNodeWithText("Чаты не найдены. Очистите поиск по списку.").assertIsDisplayed()
        compose.runOnIdle { presentation = RoomsPresentation.LOADING }
        compose.onNodeWithText("Загружаем чаты…").assertIsDisplayed()
        compose.runOnIdle { presentation = RoomsPresentation.UNAVAILABLE }
        compose.onNodeWithText("Не удалось загрузить список чатов. Проверьте подключение и повторите.").assertIsDisplayed()
        compose.runOnIdle { presentation = RoomsPresentation.EMPTY }
        compose.onNodeWithText("Чатов пока нет. Нажмите «Новый чат», чтобы начать диалог или создать канал.").assertIsDisplayed()
        compose.onNodeWithText("Чаты не найдены. Очистите поиск по списку.").assertDoesNotExist()
    }

    @Test
    fun clearIsAccessibleAndScopeChangeClearsQueryWithoutPersistingIt() {
        show()
        query("собесед")
        val clear = compose.onNodeWithContentDescription("Очистить поиск по чатам")
        clear.assertIsDisplayed()
        val target = clear.getUnclippedBoundsInRoot()
        assertTrue(target.right - target.left >= 48.dp)
        assertTrue(target.bottom - target.top >= 48.dp)
        clear.performClick()
        compose.onNodeWithTag("rooms-filter").assertIsFocused()
        compose.onNodeWithText("# Проект Й").assertIsDisplayed()
        query("собесед")
        compose.runOnIdle { account = session("https://other.invalid", "synthetic-user") }
        compose.onNodeWithText("# Проект Й").assertIsDisplayed()
        compose.onNodeWithContentDescription("Очистить поиск по чатам").assertDoesNotExist()
        query("собесед")
        compose.runOnIdle { account = session("https://other.invalid", "another-user") }
        compose.onNodeWithText("# Проект Й").assertIsDisplayed()
        compose.onNodeWithContentDescription("Очистить поиск по чатам").assertDoesNotExist()
    }

    @Test
    fun unreadDescriptionDistinguishesKnownCountFromLowerBound() {
        rooms = listOf(channel.copy(unread = 10, unreadMore = true))
        show()
        compose.onNodeWithContentDescription("Непрочитанных: не менее 10", useUnmergedTree = true).assertIsDisplayed()
        compose.onNodeWithContentDescription("Непрочитанных: 10", useUnmergedTree = true).assertDoesNotExist()

        compose.runOnIdle { rooms = listOf(channel.copy(unread = 10, unreadMore = false)) }
        compose.onNodeWithContentDescription("Непрочитанных: 10", useUnmergedTree = true).assertIsDisplayed()
        compose.onNodeWithContentDescription("Непрочитанных: не менее 10", useUnmergedTree = true).assertDoesNotExist()

        compose.runOnIdle { rooms = listOf(channel.copy(unread = 100, unreadMore = false)) }
        compose.onNodeWithContentDescription("Непрочитанных: 100", useUnmergedTree = true).assertIsDisplayed()
        compose.runOnIdle { rooms = listOf(channel.copy(unread = 100, unreadMore = true)) }
        compose.onNodeWithContentDescription("Непрочитанных: не менее 100", useUnmergedTree = true).assertIsDisplayed()
        compose.onNodeWithContentDescription("Непрочитанных: 100", useUnmergedTree = true).assertDoesNotExist()

        compose.runOnIdle { rooms = listOf(channel) }
        compose.onNodeWithContentDescription("Непрочитанных: не менее 100", useUnmergedTree = true).assertDoesNotExist()
        compose.runOnIdle {
            assertTrue(opened.isEmpty())
            assertEquals(0, refreshed)
        }
        compose.onNodeWithText("# Проект Й").performClick()
        compose.runOnIdle {
            assertEquals(listOf("room-channel"), opened)
            assertEquals(0, refreshed)
        }
    }

    @Test
    fun imeSearchRequestsKeyboardHideButRetainsFocusQueryAndLocalMatches() {
        var hides = 0
        val keyboard = object : SoftwareKeyboardController {
            override fun show() = Unit
            override fun hide() { hides++ }
        }
        show(keyboard)
        val field = compose.onNodeWithTag("rooms-filter")
        field.assertIsNotFocused()
        field.performClick()
        query("собесед")
        field.assertIsFocused()
        val before = compose.runOnIdle { hides }
        field.performImeAction()
        compose.waitForIdle()
        // Focus semantics are distinct from software keyboard visibility.
        // Verify a real callback on the provided controller, not an assumed
        // physical keyboard state in Robolectric.
        field.assertIsFocused()
        assertEquals("собесед", field.fetchSemanticsNode().config.getOrNull(SemanticsProperties.EditableText)?.text)
        compose.onNodeWithText("Собеседник").assertIsDisplayed()
        compose.onNodeWithText("# Проект Й").assertDoesNotExist()
        compose.runOnIdle {
            assertEquals("IME must invoke hide exactly once", before + 1, hides)
            assertEquals(0, refreshed)
            assertTrue(opened.isEmpty())
        }
    }
}
