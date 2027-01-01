package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.content.ActivityNotFoundException
import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.BottomAppBar
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLocale
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.alexandrkhromov2005.vaultchat.AppUpdate
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.chat.ChatSession
import io.github.alexandrkhromov2005.vaultchat.core.chat.ConnectionStatus
import io.github.alexandrkhromov2005.vaultchat.core.chat.SyncStatus
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.OutgoingEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomListItem
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.text.Normalizer
import java.util.Locale
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class RoomsViewModel(
    private val chat: ChatSession,
    private val logout: suspend () -> Unit,
    private val appScope: CoroutineScope,
) : ViewModel() {
    init {
        addCloseable(chat.retain())
    }

    /** Null until the database has answered, so that an empty list is not shown too early. */
    val rooms: StateFlow<List<RoomListItem>?> =
        chat.rooms.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), null)

    val connection: StateFlow<ConnectionStatus> = chat.connection

    val sync: StateFlow<SyncStatus> = chat.sync.status
    val completedSyncs: StateFlow<Int> = chat.sync.completed

    fun refresh() = chat.sync.requestSync()

    /** Messages that signing out would delete unsent. */
    val unsent: StateFlow<Int> = chat.outbox.unsentCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), 0)

    // Ending the session on the server must not stop when this screen goes away.
    fun logout() {
        appScope.launch { logout.invoke() }
    }
}

internal const val STOP_TIMEOUT_MS = 5_000L

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RoomsScreen(
    chat: ChatSession,
    username: String,
    server: String,
    logout: suspend () -> Unit,
    appScope: CoroutineScope,
    openRoom: (String) -> Unit,
    newChat: () -> Unit,
    roomFilter: String,
    onRoomFilter: (String) -> Unit,
    openDeviceIdentity: () -> Unit = {},
    update: AppUpdate? = null,
    appLockEnabled: Boolean = false,
    toggleAppLock: () -> Unit = {},
    switchServer: (() -> Unit)? = null,
) {
    val model = viewModel { RoomsViewModel(chat, logout, appScope) }
    val rooms by model.rooms.collectAsStateWithLifecycle()
    val connection by model.connection.collectAsStateWithLifecycle()
    val sync by model.sync.collectAsStateWithLifecycle()
    val completedSyncs by model.completedSyncs.collectAsStateWithLifecycle()
    val unsent by model.unsent.collectAsStateWithLifecycle()
    var confirmLogout by remember { mutableStateOf(false) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { TitleWithStatus("Vault Chat", connectionText(connection) ?: stringResource(R.string.connection_online)) },
                actions = {
                    AccountMenu(
                        username,
                        server,
                        onDeviceIdentity = openDeviceIdentity,
                        appLockEnabled = appLockEnabled,
                        toggleAppLock = toggleAppLock,
                        switchServer = switchServer,
                        onLogout = { if (unsent > 0) confirmLogout = true else model.logout() },
                    )
                },
            )
        },
        bottomBar = {
            BottomAppBar {
                Text(
                    stringResource(R.string.rooms_title),
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(horizontal = 16.dp),
                )
                Spacer(Modifier.weight(1f))
                TextButton(onClick = newChat) { Text(stringResource(R.string.new_chat)) }
            }
        },
    ) { padding ->
        PullToRefreshBox(
            isRefreshing = sync.running,
            onRefresh = model::refresh,
            modifier = Modifier.fillMaxSize().padding(padding),
        ) {
            val list = rooms
            Column(Modifier.fillMaxSize()) {
                if (update != null) UpdateBanner(update)
                RoomListContent(
                    rooms = list.orEmpty(),
                    presentation = roomsPresentation(list?.size, connection, sync.running, sync.failure != null, completedSyncs),
                    me = chat.me,
                    query = roomFilter,
                    onQuery = onRoomFilter,
                    openRoom = openRoom,
                    refresh = model::refresh,
                )
            }
        }
    }
    if (confirmLogout) {
        LogoutDialog(
            unsent,
            onConfirm = {
                confirmLogout = false
                model.logout()
            },
            onDismiss = { confirmLogout = false },
        )
    }
}

/**
 * A transient UI query, scoped to this signed-in account/server. Keep it in
 * ChatHome while navigating rooms, never persist it across sessions.
 */
@Composable
internal fun rememberRoomListFilter(signedIn: SessionState.SignedIn) = remember(signedIn) { mutableStateOf("") }

private fun roomFilterText(text: String): String =
    Normalizer.normalize(text, Normalizer.Form.NFC).trim().lowercase(Locale.ROOT)

@Composable
internal fun RoomListContent(
    rooms: List<RoomListItem>,
    presentation: RoomsPresentation,
    me: String,
    query: String,
    onQuery: (String) -> Unit,
    openRoom: (String) -> Unit,
    refresh: () -> Unit,
) {
    val focus = remember { FocusRequester() }
    val keyboard = LocalSoftwareKeyboardController.current
    OutlinedTextField(
        value = query,
        onValueChange = onQuery,
        label = { Text(stringResource(R.string.rooms_filter)) },
        singleLine = true,
        trailingIcon = {
            if (query.isNotEmpty()) {
                IconButton(
                    onClick = { onQuery(""); focus.requestFocus() },
                    modifier = Modifier.size(48.dp),
                ) {
                    Icon(painterResource(R.drawable.ic_close), contentDescription = stringResource(R.string.rooms_filter_clear))
                }
            }
        },
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
        // Hide only the software keyboard; keyboard and accessibility focus
        // stay in the local query, with no server search or navigation.
        keyboardActions = KeyboardActions(onSearch = { keyboard?.hide() }),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)
            .focusRequester(focus).testTag("rooms-filter"),
    )
    when (presentation) {
        RoomsPresentation.CONTENT -> {
            val normalized = roomFilterText(query)
            val shown = if (normalized.isEmpty()) rooms else {
                // Use the same displayed, localized title as RoomRow, including
                // the direct-dialog fallback; never search message previews or IDs.
                val matches = mutableListOf<RoomListItem>()
                for (item in rooms) {
                    if (roomFilterText(roomTitle(item.room, item.peerName)).contains(normalized)) matches.add(item)
                }
                matches
            }
            if (shown.isEmpty()) {
                RoomsNotice(R.string.rooms_filter_no_match)
            } else {
                // Start at the first match for a new query; a refresh with
                // the same query keeps the existing keyed lazy list.
                key(normalized) {
                    LazyColumn(Modifier.fillMaxSize().testTag("rooms-filter-results")) {
                        items(shown, key = { it.room.roomId }) { item ->
                            RoomRow(item, me = me, onClick = { openRoom(item.room.roomId) })
                        }
                    }
                }
            }
        }
        RoomsPresentation.LOADING -> RoomsNotice(R.string.rooms_loading)
        RoomsPresentation.UNAVAILABLE -> RoomsNotice(R.string.rooms_unavailable, R.string.retry, refresh)
        RoomsPresentation.EMPTY -> RoomsNotice(R.string.rooms_empty)
    }
}

/** A newer release; its page opens in the browser, where the APK is downloaded. */
@Composable
private fun UpdateBanner(update: AppUpdate) {
    val context = LocalContext.current
    Surface(color = MaterialTheme.colorScheme.secondaryContainer) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                stringResource(R.string.update_available, update.version),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = {
                try {
                    context.startActivity(Intent(Intent.ACTION_VIEW, update.page.toUri()))
                } catch (e: ActivityNotFoundException) {
                    // No browser: nothing to open the page with.
                }
            }) { Text(stringResource(R.string.update_open)) }
        }
    }
}

/** Signing out deletes the queue with the rest of the data; say so first. */
@Composable
private fun LogoutDialog(unsent: Int, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.logout_title)) },
        text = { Text(pluralStringResource(R.plurals.logout_unsent, unsent, unsent)) },
        confirmButton = {
            TextButton(onClick = onConfirm) { Text(stringResource(R.string.logout)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.logout_cancel)) }
        },
    )
}

/** A screen title with the connection state below it, when there is one to show. */
@Composable
fun TitleWithStatus(title: String, status: String?) {
    Column {
        Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis)
        if (status != null) {
            Text(
                status,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
            )
        }
    }
}

@Composable
private fun AccountMenu(
    username: String,
    server: String,
    onDeviceIdentity: () -> Unit,
    appLockEnabled: Boolean,
    toggleAppLock: () -> Unit,
    switchServer: (() -> Unit)?,
    onLogout: () -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    Box {
        IconButton(onClick = { open = true }) {
            Icon(painterResource(R.drawable.ic_more_vert), contentDescription = stringResource(R.string.menu))
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp).widthIn(max = 280.dp)) {
                Text(username, style = MaterialTheme.typography.titleSmall)
                Text(
                    server,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            HorizontalDivider()
            DropdownMenuItem(
                text = { Text(stringResource(R.string.device_identity_title)) },
                onClick = {
                    open = false
                    onDeviceIdentity()
                },
            )
            DropdownMenuItem(
                text = { Text(stringResource(if (appLockEnabled) R.string.app_lock_disable else R.string.app_lock_enable)) },
                onClick = {
                    open = false
                    toggleAppLock()
                },
            )
            if (switchServer != null) DropdownMenuItem(
                text = { Text(stringResource(R.string.switch_server_title)) },
                onClick = { open = false; switchServer() },
            )
            DropdownMenuItem(
                text = { Text(stringResource(R.string.logout)) },
                onClick = {
                    open = false
                    onLogout()
                },
            )
        }
    }
}

/** Local cached rooms stay usable while the server is unreachable. An empty local DB
 * is not proof of an empty account until a sync has succeeded. */
internal enum class RoomsPresentation { CONTENT, LOADING, UNAVAILABLE, EMPTY }

internal fun roomsPresentation(
    roomCount: Int?,
    connection: ConnectionStatus,
    refreshing: Boolean,
    syncFailed: Boolean,
    completedSyncs: Int,
): RoomsPresentation = when {
    roomCount == null -> RoomsPresentation.LOADING
    roomCount > 0 -> RoomsPresentation.CONTENT
    connection == ConnectionStatus.OFFLINE || connection == ConnectionStatus.UNREACHABLE || syncFailed ->
        RoomsPresentation.UNAVAILABLE
    refreshing || completedSyncs == 0 || connection != ConnectionStatus.ONLINE -> RoomsPresentation.LOADING
    else -> RoomsPresentation.EMPTY
}

@Composable
internal fun RoomsNotice(message: Int, actionLabel: Int? = null, action: (() -> Unit)? = null) {
    // PullToRefreshBox needs scrollable content to start a refresh.
    LazyColumn(Modifier.fillMaxSize()) {
        item {
            Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 32.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    stringResource(message),
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
                )
                if (actionLabel != null && action != null) {
                    TextButton(onClick = action, modifier = Modifier.heightIn(min = 48.dp)) {
                        Text(stringResource(actionLabel))
                    }
                }
            }
        }
    }
}

@Composable
private fun RoomRow(item: RoomListItem, me: String, onClick: () -> Unit) {
    val name = roomTitle(item.room, item.peerName)
    val title = if (item.room.kind == RoomEntity.CHANNEL) "# $name" else name
    // A queued message is newer than any stored one.
    val time = item.pendingCreatedAt ?: item.lastCreatedAt ?: item.room.lastMessageAt
    val preview = preview(item, me)
    Row(
        Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .heightIn(min = 64.dp)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // The name is already announced by the row; the initial is decorative.
        Box(Modifier.clearAndSetSemantics { }) { Avatar(name, size = 40) }
        Spacer(Modifier.size(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = if (item.unread > 0) FontWeight.SemiBold else FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (time != null) {
                    Spacer(Modifier.size(8.dp))
                    Text(
                        formatListTime(time, LocalLocale.current.platformLocale),
                        style = MaterialTheme.typography.labelMedium,
                        color = if (item.unread > 0) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                PendingIcon(item.pendingState)
                Text(
                    preview,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (item.unread > 0) {
                    Spacer(Modifier.size(8.dp))
                    UnreadBadge(item.unread, more = item.unreadMore)
                }
            }
        }
    }
}

/** The state of the room's last queued message, before its preview. */
@Composable
private fun PendingIcon(state: String?) {
    val (icon, tint) = when (state) {
        OutgoingEntity.QUEUED -> R.drawable.ic_schedule to MaterialTheme.colorScheme.onSurfaceVariant
        OutgoingEntity.SENT -> R.drawable.ic_done to MaterialTheme.colorScheme.onSurfaceVariant
        OutgoingEntity.FAILED -> R.drawable.ic_error to MaterialTheme.colorScheme.error
        else -> return
    }
    val description = stringResource(
        when (state) {
            OutgoingEntity.FAILED -> R.string.message_failed
            OutgoingEntity.SENT -> R.string.message_sent
            else -> R.string.message_queued
        },
    )
    Icon(painterResource(icon), contentDescription = description, tint = tint, modifier = Modifier.padding(end = 4.dp).size(16.dp))
}

@Composable
private fun preview(item: RoomListItem, me: String): String {
    item.pendingText?.let { pending ->
        // A queued message of files alone has no text.
        val line = pending.lineSequence().firstOrNull { it.isNotBlank() }?.trim()
            ?: if (item.pendingFiles > 0) stringResource(R.string.preview_attachment) else null
        if (line != null) return stringResource(R.string.preview_own, line)
    }
    val text = item.lastText?.lineSequence()?.firstOrNull { it.isNotBlank() }?.trim()
    val body = when {
        item.lastDeleted -> stringResource(R.string.message_deleted)
        !text.isNullOrEmpty() -> text
        !item.lastAttachments.isNullOrEmpty() -> stringResource(R.string.preview_attachment)
        else -> return roomKind(item.room)
    }
    return if (item.lastSenderId == me) stringResource(R.string.preview_own, body) else body
}

@Composable
fun Avatar(name: String, size: Int = 48) {
    Box(
        Modifier.size(size.dp).background(MaterialTheme.colorScheme.secondaryContainer, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            initial(name),
            style = if (size >= 44) MaterialTheme.typography.titleMedium else MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onSecondaryContainer,
        )
    }
}

@Composable
private fun UnreadBadge(count: Int, more: Boolean) {
    val label = when {
        count > 99 -> "99+"
        more -> "$count+"
        else -> count.toString()
    }
    val description = stringResource(
        if (more) R.string.unread_description_at_least else R.string.unread_description,
        count,
    )
    Text(
        label,
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onPrimary,
        modifier = Modifier
            .background(MaterialTheme.colorScheme.primary, CircleShape)
            .padding(horizontal = 7.dp, vertical = 3.dp)
            .clearAndSetSemantics { contentDescription = description },
    )
}
