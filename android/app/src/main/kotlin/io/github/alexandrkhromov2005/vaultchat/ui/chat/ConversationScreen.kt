package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.content.ClipData
import android.net.Uri
import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalLocale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.paging.LoadState
import androidx.paging.PagingData
import androidx.paging.cachedIn
import androidx.paging.compose.LazyPagingItems
import androidx.paging.compose.collectAsLazyPagingItems
import androidx.paging.filter
import androidx.paging.insertSeparators
import androidx.paging.map
import io.github.alexandrkhromov2005.vaultchat.Notifications
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.chat.ChatSession
import io.github.alexandrkhromov2005.vaultchat.core.chat.ConnectionStatus
import io.github.alexandrkhromov2005.vaultchat.core.chat.MAX_ATTACHMENTS
import io.github.alexandrkhromov2005.vaultchat.core.chat.MAX_TEXT_CODE_POINTS
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageChangeRules
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageEditor
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageSearch
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageSearchPage
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageText
import io.github.alexandrkhromov2005.vaultchat.core.chat.Reactions
import io.github.alexandrkhromov2005.vaultchat.core.chat.StagedFile
import io.github.alexandrkhromov2005.vaultchat.core.chat.Staging
import io.github.alexandrkhromov2005.vaultchat.core.chat.UploadProgress
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.FileEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageItem
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.OutgoingEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.OutgoingFileEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomListItem
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.runningFold
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** A row of a conversation, newest first. */
sealed interface ChatRow {
    val key: String

    /**
     * A stored message with the metadata of its files read with its page,
     * so that its message has its size from the first frame: one growing
     * after it is shown pushes the older messages, animated.
     */
    data class Message(val item: MessageItem, val files: Map<String, FileEntity> = emptyMap()) : ChatRow {
        override val key: String get() = "m${item.message.sequence}"
    }

    /** The heading of the day of the message below it. */
    data class Day(val epochDay: Long, val beforeSequence: Long) : ChatRow {
        override val key: String get() = "d$beforeSequence"
    }
}

/** The room as the screen sees it: still loading, present, or gone. */
sealed interface RoomView {
    data object Loading : RoomView

    data class Present(val item: RoomListItem) : RoomView

    /** The user is no longer a member, or the room was never theirs. */
    data object Gone : RoomView
}

class ConversationViewModel(
    private val chat: ChatSession,
    private val roomId: String,
    /** This app's package, whose providers are not read as picked files. */
    private val ownPackage: String,
    /** Reads picked files; their URIs come from the system pickers. */
    private val pick: (Uri) -> PickedFile,
) : ViewModel() {
    private val _highlighted = MutableStateFlow<Long?>(null)

    /** The search result whose context is shown and highlighted in the timeline. */
    val highlighted: StateFlow<Long?> = _highlighted

    init {
        addCloseable(chat.retain())
        viewModelScope.launch { chat.sync.completed.collectLatest { refreshReactions() } }
        // An ordinary block reset that drops the target clears its highlight.
        viewModelScope.launch {
            chat.timeline(roomId).collect { timeline ->
                val target = _highlighted.value ?: return@collect
                if (timeline == null || target < timeline.oldest || target > timeline.newest) {
                    _highlighted.value = null
                }
            }
        }
    }

    val room: StateFlow<RoomView> = chat.room(roomId)
        .runningFold(RoomView.Loading as RoomView) { previous, item ->
            when {
                item != null -> RoomView.Present(item)
                // A room that disappears while open was lost; one that never
                // appears is only reported once loading it failed.
                previous is RoomView.Present -> RoomView.Gone
                else -> previous
            }
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), RoomView.Loading)

    val rows: Flow<PagingData<ChatRow>> = chat.messages(roomId)
        .map { page ->
            page.map { ChatRow.Message(it, chat.storedFiles(roomId, it.message.attachmentIds)) as ChatRow }
                // Replies stay in the stored timeline and paging; only their
                // presentation in the room feed is hidden.
                .filter { row -> row is ChatRow.Message && row.item.message.threadRootId == null }
                .insertSeparators { newer, older ->
                    // A heading above the oldest message of each day; the list is
                    // newest first, so it goes after that message.
                    val above = (newer as? ChatRow.Message)?.item?.message ?: return@insertSeparators null
                    val below = (older as? ChatRow.Message)?.item?.message
                    val day = epochDay(above.createdAt)
                    if (below == null || epochDay(below.createdAt) != day) ChatRow.Day(day, above.sequence) else null
                }
        }
        .cachedIn(viewModelScope)

    val connection: StateFlow<ConnectionStatus> = chat.connection

    /** The oldest stored message; it grows when the room was reset to its latest page. */
    val oldest: StateFlow<Long?> = chat.timeline(roomId).map { it?.oldest }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), null)

    private val _contextVersion = MutableStateFlow(0)

    /** Changes after a context page replaces the stored block, so the pager reloads it. */
    val contextVersion: StateFlow<Int> = _contextVersion

    val search = MessageSearch(
        viewModelScope,
        chat.me,
        search = { room, query, mode, cursor -> searchPage(room, query, mode, cursor) },
        storedNames = { ids -> chat.sync.storedProfiles(ids) },
        loadNames = { ids -> chat.sync.resolveProfiles(ids) },
    )

    /** The open message thread of this room; one controller lives with the room's screen. */
    val threads = chat.threads(roomId)

    fun openThread(rootId: String) {
        val current = room.value
        if (current !is RoomView.Present || current.item.room.encryptionMode != "plain") return
        threads.open(rootId)
    }

    fun closeThread() = threads.close()

    fun refreshThread() = threads.refresh()

    fun loadOlderThread() = threads.loadOlder()

    fun retryThread() = threads.retry()

    fun updateThreadComposer(text: String) = threads.onComposerChange(text)

    fun sendThread() = threads.send()

    fun retryThreadSend() = threads.retrySend()

    private suspend fun searchPage(roomId: String, query: String, mode: String, cursor: String): MessageSearchPage {
        val current = room.value
        if (current !is RoomView.Present) throw ApiException(404, ApiException.HTTP_ERROR, "room not found")
        if (current.item.room.encryptionMode != "plain") {
            throw ApiException(409, ApiException.HTTP_ERROR, "search unavailable")
        }
        return chat.sync.searchMessages(roomId, query, mode, cursor)
    }

    fun openSearch() {
        val current = room.value
        if (current !is RoomView.Present || current.item.room.encryptionMode != "plain") return
        search.open(roomId)
    }

    fun closeSearch() = search.close()

    fun updateSearchQuery(text: String) = search.onQueryChange(text)

    fun selectSearchMode(mode: MessageSearch.Mode) = search.onModeChange(mode)

    fun submitSearch() = search.submit()

    fun retrySearch() = search.retry()

    fun moreSearch() = search.loadMore()

    /** Closes the results and opens the history context around [sequence], highlighting it. */
    fun openSearchResult(sequence: Long) {
        if (sequence < 1) return
        val threadRootId = search.state.value.results
            .firstOrNull { it.message.sequence == sequence }?.message?.threadRootId
        if (threadRootId != null) {
            search.close()
            _highlighted.value = null
            openThread(threadRootId)
            return
        }
        search.close()
        _highlighted.value = null
        viewModelScope.launch {
            try {
                if (chat.sync.openContext(roomId, sequence)) {
                    _highlighted.value = sequence
                    if (sequence > 1) {
                        try {
                            chat.sync.loadOlder(roomId)
                        } catch (e: kotlinx.coroutines.CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            // Keep the opened context and highlight; older history stays retryable.
                        }
                    }
                    _contextVersion.update { it + 1 }
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                // The room or connection is unavailable; the timeline stays as it was.
            }
        }
    }

    fun clearHighlight() {
        _highlighted.value = null
    }

    private val _reactionFailures = MutableSharedFlow<Unit>(extraBufferCapacity = 1)

    /** A reaction the server did not change. */
    val reactionFailures: SharedFlow<Unit> = _reactionFailures

    /** Puts ([reacted]) or removes one of the user's reactions to a stored message. */
    fun react(messageId: String, reaction: String, reacted: Boolean) {
        val current = room.value
        if (current !is RoomView.Present || current.item.room.encryptionMode != "plain") return
        viewModelScope.launch {
            try {
                chat.sync.setReaction(roomId, messageId, reaction, reacted)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                _reactionFailures.tryEmit(Unit)
            }
        }
    }

    /**
     * Rereads the reactions of the latest messages when the room opens and
     * after every sync, which follows a reconnect: reactions changed while
     * the WebSocket was down reach no catch-up (docs/android/sync.md).
     */
    private suspend fun refreshReactions() {
        if (chat.room(roomId).first()?.room?.encryptionMode != "plain") return
        try {
            chat.sync.refreshReactions(roomId)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // The next sync or opening tries again.
        }
    }

    /** Editing in the composer and deleting stored messages (ADR 0016); not queued. */
    val editor = MessageEditor(viewModelScope, roomId, chat.sync) { chat.message(roomId, it) }

    /** Whether the menu offers editing [message] now; the server decides again. */
    fun canEdit(message: MessageEntity): Boolean {
        val current = room.value as? RoomView.Present ?: return false
        return MessageChangeRules.canEdit(message, current.item.room, chat.me, System.currentTimeMillis() * 1000)
    }

    fun canDelete(message: MessageEntity): Boolean {
        val current = room.value as? RoomView.Present ?: return false
        return MessageChangeRules.canDelete(message, current.item.room, chat.me)
    }

    fun startEdit(message: MessageEntity) {
        if (canEdit(message)) editor.start(message)
    }

    fun deleteMessage(message: MessageEntity) {
        if (canDelete(message)) editor.delete(message)
    }

    // Failed rows the user deleted or queued again; they leave the screen at once.
    private val dismissed = ConcurrentHashMap.newKeySet<String>()

    /**
     * Messages of this room that are queued, sent but not yet in the stored
     * history, or failed, and those that just left the queue (Handoff).
     */
    val outgoing: StateFlow<List<OutgoingRow>> = chat.outbox.outgoing(roomId)
        .handedOver(dismissed) { SystemClock.elapsedRealtime() }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyList())

    private val seenFiles = chat.outbox.outgoingFiles(roomId).keptForHandoff()

    /** The files of the outgoing rows on screen, by message key. */
    val outgoingFiles: StateFlow<Map<String, List<OutgoingFileEntity>>> = combine(outgoing, seenFiles) { rows, files ->
        rows.mapNotNull { row -> files[row.clientMessageId]?.let { row.clientMessageId to it } }.toMap()
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), emptyMap())

    val uploads: StateFlow<Map<String, UploadProgress>> = chat.outbox.progress

    private val _draft = MutableStateFlow<List<StagedFile>>(emptyList())

    /** Files picked for the next message, copied and checked (Staging). */
    val draft: StateFlow<List<StagedFile>> = _draft

    private val _staging = MutableStateFlow(0)
    private val attachMutex = Mutex()

    /** Picked files still being copied. */
    val staging: StateFlow<Int> = _staging

    private val _notices = MutableSharedFlow<DraftNotice>(extraBufferCapacity = MAX_ATTACHMENTS + 1)

    /** Picked files that were not attached, and why. */
    val notices: SharedFlow<DraftNotice> = _notices

    // Draft files a send is queuing; they are not deleted when the screen closes.
    private val queuing = ConcurrentHashMap.newKeySet<String>()

    @Volatile
    private var cleared = false

    /**
     * Copies and checks picked files, up to [MAX_ATTACHMENTS] in the draft,
     * one after another, so that they keep the order they were picked in.
     */
    fun attach(uris: List<Uri>) {
        val room = MAX_ATTACHMENTS - _draft.value.size - _staging.value
        if (uris.size > room) _notices.tryEmit(DraftNotice(null, null))
        val taken = uris.take(room.coerceAtLeast(0))
        if (taken.isEmpty()) return
        _staging.update { it + taken.size }
        viewModelScope.launch {
            attachMutex.withLock {
                if (chat.room(roomId).first()?.room?.encryptionMode != "plain") {
                    _staging.update { it - taken.size }
                    return@withLock
                }
                withContext(Dispatchers.IO) {
                    for (uri in taken) {
                        try {
                            stage(uri)
                        } finally {
                            _staging.update { it - 1 }
                        }
                    }
                }
            }
        }
    }

    private fun stage(uri: Uri) {
        if (!isPickable(uri, ownPackage)) {
            _notices.tryEmit(DraftNotice(uri.lastPathSegment, Staging.Problem.UNREADABLE))
            return
        }
        val picked = pick(uri)
        val input = try {
            picked.open()
        } catch (e: Exception) {
            null
        }
        when (val result = if (input == null) Staging.Result.Refused(Staging.Problem.UNREADABLE) else chat.staging.stage(picked.name, input)) {
            is Staging.Result.Staged -> if (cleared) chat.staging.delete(listOf(result.file.staged)) else _draft.update { it + result.file }
            is Staging.Result.Refused -> _notices.tryEmit(DraftNotice(picked.name, result.problem))
        }
    }

    fun detach(staged: String) {
        _draft.update { files -> files.filterNot { it.staged == staged } }
        chat.staging.delete(listOf(staged))
    }

    /**
     * Queues [text] with the draft's files and reports whether it was queued,
     * so that the composer keeps what was not. It is stored even if the
     * screen closes at once; files picked meanwhile stay in the draft.
     */
    fun send(text: String, onResult: (Boolean) -> Unit) {
        val files = _draft.value
        viewModelScope.launch {
            if (chat.room(roomId).first()?.room?.encryptionMode != "plain") {
                onResult(false)
                return@launch
            }
            queuing += files.map { it.staged }
            val queued = withContext(NonCancellable) {
                try {
                    chat.outbox.send(roomId, text, files)
                } catch (e: Exception) {
                    false
                }
            }
            if (queued) _draft.update { it - files.toSet() }
            queuing -= files.map { it.staged }.toSet()
            onResult(queued)
        }
    }

    /** Cancels a message whose files are not all uploaded yet. */
    fun cancel(clientMessageId: String) {
        dismissed += clientMessageId
        outboxWork { chat.outbox.cancel(clientMessageId) }
    }

    override fun onCleared() {
        cleared = true
        search.close()
        threads.dispose()
        // A draft that is not sent is not kept (docs/android/attachments.md).
        chat.staging.delete(_draft.value.map { it.staged }.filter { it !in queuing })
    }

    fun retry(clientMessageId: String) {
        dismissed += clientMessageId
        outboxWork { chat.outbox.retry(clientMessageId) }
    }

    fun delete(clientMessageId: String) {
        dismissed += clientMessageId
        outboxWork { chat.outbox.delete(clientMessageId) }
    }

    private fun outboxWork(work: suspend () -> Unit) {
        viewModelScope.launch {
            withContext(NonCancellable) {
                try {
                    work()
                } catch (e: Exception) {
                    // A database failure; nothing else to do here.
                }
            }
        }
    }

    /** Marks the room read up to its newest message, which the reader sees. */
    fun markRead() {
        viewModelScope.launch {
            try {
                chat.sync.markRead(roomId)
            } catch (e: Exception) {
                // Only the unread count is affected.
            }
        }
    }
}

/**
 * Removes the room's notification whenever the room comes on screen: when it
 * opens, and when the user comes back to it, say by unlocking the phone with
 * the room open after a message notified.
 */
@Composable
internal fun RemoveRoomNotice(roomId: String, remove: () -> Unit) {
    LifecycleResumeEffect(roomId) {
        remove()
        onPauseOrDispose { }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConversationScreen(chat: ChatSession, roomId: String, onBack: () -> Unit, onMembers: () -> Unit) {
    val application = LocalContext.current.applicationContext
    val model = viewModel { ConversationViewModel(chat, roomId, application.packageName, application.contentResolver::picked) }
    val room by model.room.collectAsStateWithLifecycle()
    val connection by model.connection.collectAsStateWithLifecycle()
    val rows = model.rows.collectAsLazyPagingItems()
    val outgoing by model.outgoing.collectAsStateWithLifecycle()
    val outgoingFiles by model.outgoingFiles.collectAsStateWithLifecycle()
    val uploads by model.uploads.collectAsStateWithLifecycle()
    val draft by model.draft.collectAsStateWithLifecycle()
    val staging by model.staging.collectAsStateWithLifecycle()
    val callView by chat.calls.view.collectAsStateWithLifecycle()
    val searchState by model.search.state.collectAsStateWithLifecycle()
    val highlighted by model.highlighted.collectAsStateWithLifecycle()
    val contextVersion by model.contextVersion.collectAsStateWithLifecycle()
    val editing by model.editor.editing.collectAsStateWithLifecycle()
    val threadState by model.threads.state.collectAsStateWithLifecycle()

    LaunchedEffect(room) {
        if (room == RoomView.Gone) {
            model.clearHighlight()
            model.closeThread()
            onBack()
        }
    }
    val appContext = LocalContext.current.applicationContext
    RemoveRoomNotice(roomId) { Notifications.cancel(appContext, roomId) }
    // A reset drops the older history the pager has already seen to its end;
    // it must start over to page through it again.
    val oldest by model.oldest.collectAsStateWithLifecycle()
    var seenOldest by remember { mutableStateOf<Long?>(null) }
    LaunchedEffect(oldest) {
        val previous = seenOldest
        val current = oldest
        seenOldest = current
        if (previous != null && current != null && current > previous) rows.refresh()
    }
    LaunchedEffect(contextVersion) {
        if (contextVersion > 0) rows.refresh()
    }

    val present = (room as? RoomView.Present)?.item
    LaunchedEffect(present?.room?.encryptionMode) {
        if (present != null && present.room.encryptionMode != "plain") {
            model.closeSearch()
            model.closeThread()
        }
    }
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val files = rememberFileActions(chat.attachments) { message -> scope.launch { snackbar.showSnackbar(message) } }
    var microphoneDenied by remember(roomId) { mutableStateOf(false) }
    val startCall = rememberCallStarter(appContext, chat.calls, roomId) { microphoneDenied = true }
    val resources = LocalResources.current
    LaunchedEffect(model) {
        model.notices.collect { notice ->
            val name = notice.name.orEmpty()
            val message = when (notice.problem) {
                null -> resources.getString(R.string.draft_too_many)
                Staging.Problem.EMPTY -> resources.getString(R.string.draft_empty, name)
                Staging.Problem.TOO_LARGE -> resources.getString(R.string.draft_too_large, name)
                Staging.Problem.UNSUPPORTED -> resources.getString(R.string.draft_unsupported, name)
                Staging.Problem.UNREADABLE -> resources.getString(R.string.draft_unreadable, name)
            }
            snackbar.showSnackbar(message)
        }
    }
    LaunchedEffect(model) {
        model.reactionFailures.collect { snackbar.showSnackbar(resources.getString(R.string.reaction_failed)) }
    }
    LaunchedEffect(model) {
        model.editor.notices.collect { notice ->
            val message = when (notice) {
                MessageEditor.Notice.CONFLICT -> R.string.edit_conflict
                MessageEditor.Notice.DELETED -> R.string.edit_deleted
                MessageEditor.Notice.EXPIRED -> R.string.edit_expired
                MessageEditor.Notice.FORBIDDEN -> R.string.edit_forbidden
                MessageEditor.Notice.REJECTED -> R.string.edit_rejected
                MessageEditor.Notice.FAILED -> R.string.edit_failed
                MessageEditor.Notice.DELETE_FORBIDDEN -> R.string.delete_forbidden
                MessageEditor.Notice.DELETE_FAILED -> R.string.delete_failed
            }
            snackbar.showSnackbar(resources.getString(message))
        }
    }
    val changes = remember(model) {
        MessageChanges(
            canEdit = model::canEdit,
            canDelete = model::canDelete,
            onEdit = model::startEdit,
            onDelete = model::deleteMessage,
        )
    }
    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(painterResource(R.drawable.ic_arrow_back), contentDescription = stringResource(R.string.back))
                    }
                },
                title = {
                    if (present != null) {
                        val channel = present.room.kind == RoomEntity.CHANNEL
                        val members = stringResource(R.string.members_open)
                        // A channel's title leads to its members, as in other messengers.
                        Box(
                            if (channel) {
                                Modifier.fillMaxWidth().clickable(onClickLabel = members, onClick = onMembers)
                            } else {
                                Modifier
                            },
                        ) {
                            TitleWithStatus(
                                roomTitle(present.room, present.peerName),
                                connectionText(connection) ?: roomKind(present.room),
                            )
                        }
                    }
                },
                actions = {
                    if (present?.room?.encryptionMode == "plain") {
                        IconButton(onClick = model::openSearch) {
                            Icon(painterResource(R.drawable.ic_search), contentDescription = stringResource(R.string.message_search_open))
                        }
                    }
                    if (present?.room?.kind == RoomEntity.DIRECT) {
                        TextButton(
                            enabled = present.room.encryptionMode == "plain" && (callView == null || callView?.state == "ended"),
                            onClick = {
                                if (present.room.encryptionMode == "plain") {
                                    microphoneDenied = false
                                    startCall(roomId)
                                }
                            },
                        ) { Text(stringResource(R.string.call_start)) }
                    }
                    if (present?.room?.kind == RoomEntity.CHANNEL) {
                        IconButton(onClick = onMembers) {
                            Icon(painterResource(R.drawable.ic_group), contentDescription = stringResource(R.string.members_open))
                        }
                    }
                },
            )
        },
        bottomBar = {
            if (present != null) {
                Composer(
                    draft = draft,
                    staging = staging,
                    readOnly = present.room.encryptionMode != "plain",
                    stagedFile = chat.attachments::staged,
                    onAttach = model::attach,
                    onDetach = model::detach,
                    onSend = model::send,
                    editing = editing,
                    onSave = model.editor::save,
                    onCancelEdit = model.editor::cancel,
                )
            }
        },
    ) { padding ->
        CompositionLocalProvider(LocalFileSource provides chat.attachments, LocalFileActions provides files) {
            Column(Modifier.fillMaxSize().padding(padding)) {
                CallPanel(chat.calls)
                if (microphoneDenied && present?.room?.kind == RoomEntity.DIRECT && present.room.encryptionMode == "plain" &&
                    (callView == null || callView?.state == "ended")
                ) {
                    key(roomId) {
                        MicrophonePermissionRecovery(
                            incoming = false,
                            onOpenSettings = { openCallPermissionSettings(appContext) },
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                            onDismiss = { microphoneDenied = false },
                        )
                    }
                }
                Box(Modifier.weight(1f)) {
                    if (searchState.open && present?.room?.encryptionMode == "plain") {
                        MessageSearchPanel(
                            state = searchState,
                            me = chat.me,
                            onQueryChange = model::updateSearchQuery,
                            onModeChange = model::selectSearchMode,
                            onSubmit = model::submitSearch,
                            onClose = model::closeSearch,
                            onRetry = model::retrySearch,
                            onMore = model::moreSearch,
                            onOpen = model::openSearchResult,
                        )
                    } else {
                        Messages(
                            rows,
                            outgoing,
                            me = chat.me,
                            channel = present?.room?.kind == RoomEntity.CHANNEL,
                            onNewestSeen = model::markRead,
                            onRetry = model::retry,
                            onDelete = model::delete,
                            outgoingFiles = outgoingFiles,
                            uploads = uploads,
                            onCancel = model::cancel,
                            highlighted = highlighted,
                            onReact = if (present?.room?.encryptionMode == "plain") model::react else null,
                            changes = if (present?.room?.encryptionMode == "plain") changes else null,
                            onOpenThread = if (present?.room?.encryptionMode == "plain") model::openThread else null,
                        )
                    }
                }
            }
            files.viewing?.let { ImageViewer(it, files) }
        }
    }
    if (threadState.rootId != null) {
        MessageThreadDialog(
            state = threadState,
            me = chat.me,
            onDismiss = model::closeThread,
            onLoadOlder = model::loadOlderThread,
            onRetry = model::retryThread,
            onComposerChange = model::updateThreadComposer,
            onSend = model::sendThread,
            onRetrySend = model::retryThreadSend,
        )
    }
}

/**
 * The message field. Text is sent as typed, without trimming; the send
 * button is enabled only for text the server accepts (MessageText).
 */
@Composable
internal fun Composer(
    draft: List<StagedFile>,
    staging: Int,
    readOnly: Boolean,
    stagedFile: (String) -> File,
    onAttach: (List<Uri>) -> Unit,
    onDetach: (String) -> Unit,
    onSend: (String, (Boolean) -> Unit) -> Unit,
    /** The stored message being edited instead of writing a new one. */
    editing: MessageEditor.Editing? = null,
    /** Saves the edited text and reports whether editing ended. */
    onSave: (String, (Boolean) -> Unit) -> Unit = { _, done -> done(false) },
    onCancelEdit: () -> Unit = {},
) {
    var text by rememberSaveable { mutableStateOf("") }
    var sending by remember { mutableStateOf(false) }
    var sendingEdit by remember { mutableStateOf(false) }
    var queueFailed by rememberSaveable { mutableStateOf(false) }
    // The draft waits while a message is edited, and comes back after it.
    var stash by rememberSaveable { mutableStateOf<String?>(null) }
    var editedId by rememberSaveable { mutableStateOf<String?>(null) }
    val field = remember { FocusRequester() }
    val editingId = editing?.messageId
    LaunchedEffect(editingId) {
        if (editingId == editedId) return@LaunchedEffect
        if (editingId != null) {
            if (editedId == null) stash = text
            text = editing.current
        } else {
            text = stash.orEmpty()
            stash = null
        }
        editedId = editingId
        // The user, and TalkBack, go to the text to change.
        if (editingId != null) field.requestFocus()
    }
    // A save under way may have reached the server: its answer decides how
    // editing ends, and the text it saves stays as it is. Back then leaves
    // the conversation as the top bar's arrow does, which cancels the save
    // with the screen's ViewModel and reports nothing.
    val saving = editing?.saving == true
    BackHandler(enabled = editing != null && !saving, onBack = onCancelEdit)
    val problem = MessageText.check(text)
    val length = MessageText.length(text)
    val sendable = when {
        readOnly || sending -> false
        // A message with files may lose its text, not the files.
        editing != null -> !editing.saving && !editing.deleted && (problem == null || (text.isEmpty() && editing.hasFiles))
        // Files may go without text, but not with text the server rejects.
        else -> staging == 0 && (problem == null || (text.isEmpty() && draft.isNotEmpty()))
    }
    // A send first queues locally; actual upload/delivery is represented by
    // the outgoing message. The composer must not suggest it reached the server.
    val activityLabel = when {
        readOnly -> null
        saving || (sending && sendingEdit) -> stringResource(R.string.composer_saving)
        sending -> stringResource(R.string.composer_queuing)
        editing == null && staging > 0 -> stringResource(R.string.composer_staging)
        else -> null
    }
    Surface(color = MaterialTheme.colorScheme.surfaceContainer) {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().imePadding().padding(vertical = 6.dp)) {
            if (editing != null) {
                EditingBanner(editing, onCancelEdit)
            } else {
                DraftFiles(draft, staging, stagedFile, onDetach)
            }
            ComposerRow(
                text,
                {
                    if (editing == null && text != it) queueFailed = false
                    text = it
                },
                problem,
                length,
                sendable,
                readOnly,
                activityLabel = activityLabel,
                queueFailed = !readOnly && editing == null && queueFailed && activityLabel == null,
                locked = saving,
                field = field,
                canAttach = editing == null && draft.size + staging < MAX_ATTACHMENTS,
                onAttach = onAttach,
                sendLabel = stringResource(if (editing != null) R.string.composer_save else R.string.composer_send),
            ) {
                val sent = text
                sendingEdit = editing != null
                sending = true
                if (editing != null) {
                    // The text stays until editing ends, which brings the draft back.
                    onSave(sent) { sending = false }
                } else {
                    queueFailed = false
                    onSend(sent) { queued ->
                        sending = false
                        queueFailed = !queued
                        // Text typed meanwhile stays. Editing may have started
                        // meanwhile and put the sent text aside: once queued,
                        // it does not come back as the draft.
                        when {
                            !queued -> Unit
                            editedId != null -> if (stash == sent) stash = ""
                            text == sent -> text = ""
                        }
                    }
                }
            }
        }
    }
}

/** What is being edited: the message as it is stored now, and a way back to the draft. */
@Composable
private fun EditingBanner(editing: MessageEditor.Editing, onCancel: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(
            painterResource(R.drawable.ic_edit),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(18.dp),
        )
        // Said when editing starts and when the message changes meanwhile.
        Column(
            Modifier.weight(1f).padding(start = 8.dp).semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
        ) {
            Text(
                stringResource(R.string.composer_editing),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
            )
            Text(
                if (editing.deleted) stringResource(R.string.message_deleted) else editing.current,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        IconButton(onClick = onCancel, enabled = !editing.saving) {
            Icon(painterResource(R.drawable.ic_close), contentDescription = stringResource(R.string.composer_editing_cancel))
        }
    }
}

@Composable
private fun ComposerRow(
    text: String,
    onText: (String) -> Unit,
    problem: MessageText.Problem?,
    length: Int,
    sendable: Boolean,
    readOnly: Boolean,
    activityLabel: String?,
    queueFailed: Boolean,
    /** The text is being saved and cannot change. */
    locked: Boolean,
    field: FocusRequester,
    canAttach: Boolean,
    onAttach: (List<Uri>) -> Unit,
    sendLabel: String,
    onSend: () -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 8.dp),
        verticalAlignment = Alignment.Bottom,
    ) {
        AttachButton(enabled = !readOnly && canAttach, onPicked = onAttach)
        Column(Modifier.weight(1f)) {
            OutlinedTextField(
                value = text,
                enabled = !readOnly,
                readOnly = locked,
                // Pasted Windows line ends would otherwise be rejected as
                // control characters; what is queued is what is shown.
                onValueChange = { onText(it.replace("\r\n", "\n").replace('\r', '\n')) },
                label = { Text(stringResource(R.string.composer_hint)) },
                maxLines = COMPOSER_LINES,
                shape = RoundedCornerShape(16.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = MaterialTheme.colorScheme.primary,
                    unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                    focusedContainerColor = MaterialTheme.colorScheme.surface,
                    unfocusedContainerColor = MaterialTheme.colorScheme.surface,
                ),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences),
                modifier = Modifier.fillMaxWidth().focusRequester(field),
            )
            val hint = when {
                readOnly -> stringResource(R.string.composer_mode_unsupported)
                problem == MessageText.Problem.INVALID_CHARACTER -> stringResource(R.string.composer_invalid)
                length > MAX_TEXT_CODE_POINTS - COUNTER_FROM_END ->
                    stringResource(R.string.composer_too_long, length, MAX_TEXT_CODE_POINTS)
                else -> null
            }
            if (hint != null) {
                Text(
                    hint,
                    style = MaterialTheme.typography.labelSmall,
                    color = if (problem != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                    // Announced when it explains why the text cannot be sent,
                    // not on every key press near the limit.
                    modifier = Modifier.padding(start = 16.dp, top = 2.dp)
                        .then(if (problem != null) Modifier.semantics { liveRegion = LiveRegionMode.Polite } else Modifier),
                )
            }
            // Pending work and local queue failure are separate from text
            // validation and the delivery state of already queued messages.
            if (activityLabel != null || queueFailed) {
                Text(
                    activityLabel ?: stringResource(R.string.composer_queue_failed),
                    style = MaterialTheme.typography.labelSmall,
                    color = if (queueFailed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 16.dp, top = 2.dp)
                        .semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
        }
        IconButton(onClick = onSend, enabled = sendable) {
            Icon(
                painterResource(R.drawable.ic_send),
                contentDescription = sendLabel,
                tint = if (sendable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private const val COMPOSER_LINES = 6

// The counter appears this close to the limit.
private const val COUNTER_FROM_END = 200

internal const val HISTORY_VIEWPORT_TAG = "conversation-history-viewport"
internal const val HISTORY_LIST_TAG = "conversation-history"
internal const val HISTORY_JUMP_TAG = "history-jump-down"

@Composable
internal fun Messages(
    rows: LazyPagingItems<ChatRow>,
    outgoing: List<OutgoingRow>,
    me: String,
    channel: Boolean,
    onNewestSeen: () -> Unit,
    onRetry: (String) -> Unit,
    onDelete: (String) -> Unit,
    outgoingFiles: Map<String, List<OutgoingFileEntity>> = emptyMap(),
    uploads: Map<String, UploadProgress> = emptyMap(),
    onCancel: (String) -> Unit = {},
    highlighted: Long? = null,
    /** Puts or removes a reaction to a stored message; null where reactions are not offered. */
    onReact: ((messageId: String, reaction: String, reacted: Boolean) -> Unit)? = null,
    /** Edits and deletions of stored messages; null where they are not offered. */
    changes: MessageChanges? = null,
    /** Opens the thread of a root message; null where threads are not offered. */
    onOpenThread: ((rootId: String) -> Unit)? = null,
) {
    val listState = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val historyFocus = remember { FocusRequester() }
    var jumpFocused by remember { mutableStateOf(false) }
    val jumpDistance = with(LocalDensity.current) { 48.dp.roundToPx() }
    // A reverse layout scrolls toward index zero to reach its bottom.
    // Use real layout state, not the unread count or a guessed message ID.
    val showJump by remember(listState, jumpDistance) {
        derivedStateOf {
            listState.canScrollBackward &&
                (listState.firstVisibleItemIndex > 0 || listState.firstVisibleItemScrollOffset >= jumpDistance)
        }
    }
    val refresh = rows.loadState.refresh
    // Own messages whose stored copy is loaded are shown from the history only.
    val snapshot = rows.itemSnapshotList
    val claims = remember(snapshot, me) { Handoff.claims(snapshot, me) }
    val shown = remember(outgoing, claims, outgoingFiles) { Handoff.visible(outgoing, claims, outgoingFiles) }
    // Outgoing rows precede the stored rows; day headings are part of snapshot.
    LaunchedEffect(highlighted, snapshot, shown.size) {
        if (highlighted == null) return@LaunchedEffect
        val index = snapshot.indexOfFirst { row ->
            row is ChatRow.Message && row.item.message.sequence == highlighted
        }
        if (index >= 0) listState.scrollToItem(shown.size + index)
    }
    // Outgoing messages are the first items; the newest stored one follows
    // them. Long outgoing messages may fill the screen, so what is in view is
    // read from the layout, not from the first index.
    val shownCount by rememberUpdatedState(shown.size)
    fun inView(index: Int) = listState.layoutInfo.visibleItemsInfo.any { it.index == index }

    // At the very bottom the list stays there when a message arrives, so that
    // it pushes the older ones up instead of appearing below the screen.
    val bottom = shown.lastOrNull()?.let { Handoff.key(it, claims) }
        ?: snapshot.firstOrNull()?.let { Handoff.key(it, claims) }
    val pinned by remember { derivedStateOf { listState.firstVisibleItemIndex == 0 && listState.firstVisibleItemScrollOffset == 0 } }
    val seenBottom = remember { SeenKey(bottom) }
    SideEffect {
        if (bottom != seenBottom.key) {
            seenBottom.key = bottom
            if (pinned) listState.requestScrollToItem(0)
        }
    }
    // Otherwise follow new stored messages while the newest one, or the one
    // it pushed up, is in view, also with outgoing rows below the view.
    val newest = snapshot.firstOrNull()?.key
    LaunchedEffect(newest) {
        if (!pinned && (inView(shownCount) || inView(shownCount + 1))) listState.animateScrollToItem(0)
    }
    // The room is read once its newest message is on screen, not while the
    // reader is scrolled up in the history.
    val atNewest by remember { derivedStateOf { inView(shownCount) } }
    LifecycleResumeEffect(newest, atNewest) {
        if (newest != null && atNewest) onNewestSeen()
        onPauseOrDispose { }
    }
    // A message the user has just queued (or queued again) is brought into
    // view; one leaving the queue moves nothing.
    val lastQueued = outgoing.filter { it.leftAt == null }.maxOfOrNull { it.entity.position }
    var seenQueued by remember { mutableStateOf(lastQueued) }
    LaunchedEffect(lastQueued) {
        val previous = seenQueued
        seenQueued = lastQueued
        if (lastQueued != null && (previous == null || lastQueued > previous)) listState.animateScrollToItem(0)
    }

    if (snapshot.isEmpty() && shown.isEmpty()) {
        when {
            refresh is LoadState.Loading || rows.loadState.mediator?.refresh is LoadState.Loading -> Centered(Modifier.fillMaxSize()) {
                CircularProgressIndicator()
            }
            refresh is LoadState.Error -> Centered(Modifier.fillMaxSize()) {
                LoadError(refresh.error, onRetry = rows::retry)
            }
            else -> Centered(Modifier.fillMaxSize()) {
                Text(
                    stringResource(R.string.conversation_empty),
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        return
    }

    BoxWithConstraints(Modifier.fillMaxSize().testTag(HISTORY_VIEWPORT_TAG)) {
        // On medium+ layouts the action gets a fixed end-side rail, even
        // while hidden. Changing the list width when it appears would rewrap
        // history and displace the reader's anchor. Compact widths (or a rail
        // too wide at the current font scale) keep the existing floating UI.
        val desiredRail = 112.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)
        val railWidth = if (maxWidth >= 600.dp && desiredRail <= maxWidth * 0.25f) desiredRail else 0.dp
        val historyWidth = maxWidth - railWidth
        // Console messages use the full history row; attachments retain the same bound.
        val contentWidth = historyWidth * CONTENT_WIDTH
        val historyLabel = stringResource(R.string.history_list_description)
        MessageList(
            rows, snapshot, shown, claims, listState, me, channel, contentWidth, onRetry, onDelete,
            outgoingFiles, uploads, onCancel, highlighted, onReact, changes, onOpenThread,
            modifier = (if (railWidth > 0.dp) {
                Modifier.align(Alignment.TopStart).width(historyWidth).fillMaxHeight()
            } else {
                Modifier.fillMaxSize()
            })
                .focusRequester(historyFocus)
                .focusable()
                .semantics { contentDescription = historyLabel }
                .testTag(HISTORY_LIST_TAG),
        )
        if (showJump) {
            val label = stringResource(R.string.history_jump_down_description)
            FilledTonalButton(
                onClick = {
                    // When a keyboard/D-pad user activates this disappearing
                    // control, return input focus to the existing history.
                    // Pointer activation need not move focus from the composer.
                    if (jumpFocused) historyFocus.requestFocus()
                    // This is only local navigation. The existing visibility
                    // check above still decides whether the latest row is read.
                    scope.launch { listState.scrollToItem(0) }
                },
                modifier = Modifier.align(Alignment.BottomEnd)
                    .padding(end = 16.dp, bottom = 8.dp)
                    .then(if (railWidth > 0.dp) Modifier.widthIn(max = railWidth - 16.dp) else Modifier)
                    .heightIn(min = 48.dp)
                    .onFocusChanged { jumpFocused = it.isFocused }
                    .semantics { contentDescription = label }
                    .testTag(HISTORY_JUMP_TAG),
            ) {
                Text(
                    stringResource(R.string.history_jump_down),
                    modifier = Modifier.clearAndSetSemantics { },
                )
            }
        }
    }
}

private class SeenKey(var key: Any?)

@Composable
private fun MessageList(
    rows: LazyPagingItems<ChatRow>,
    snapshot: List<ChatRow?>,
    outgoing: List<OutgoingRow>,
    claims: Map<String, MessageEntity>,
    listState: LazyListState,
    me: String,
    channel: Boolean,
    contentWidth: Dp,
    onRetry: (String) -> Unit,
    onDelete: (String) -> Unit,
    outgoingFiles: Map<String, List<OutgoingFileEntity>>,
    uploads: Map<String, UploadProgress>,
    onCancel: (String) -> Unit,
    highlighted: Long?,
    onReact: ((messageId: String, reaction: String, reacted: Boolean) -> Unit)?,
    changes: MessageChanges?,
    onOpenThread: ((rootId: String) -> Unit)?,
    modifier: Modifier,
) {
    val append = rows.loadState.append
    LazyColumn(
        state = listState,
        reverseLayout = true,
        modifier = modifier,
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
    ) {
        // Outgoing messages come after every stored one, in queue order; the
        // layout is reversed, so the last of them is the first item. A
        // message keeps its key from the queue into the history (Handoff).
        items(outgoing.asReversed(), key = { Handoff.key(it, claims) }) { row ->
            OutgoingConsoleMessage(
                row,
                outgoingFiles[row.clientMessageId].orEmpty(),
                uploads[row.clientMessageId],
                contentWidth,
                onRetry,
                onDelete,
                onCancel,
                Modifier.animateItem(),
            )
        }
        // Stored rows come from the snapshot [claims] were taken from, so a
        // page that arrives before the next composition cannot show a
        // message next to its outgoing row; reading [rows] loads more.
        items(count = snapshot.size, key = { index -> snapshot[index]?.let { Handoff.key(it, claims) } ?: index }) { index ->
            if (index < rows.itemCount) rows[index]
            when (val row = snapshot[index]) {
                is ChatRow.Message -> {
                    val message = row.item.message
                    ConsoleMessage(
                        row.item,
                        row.files,
                        own = message.senderId == me,
                        maxWidth = contentWidth,
                        highlighted = message.sequence == highlighted,
                        onReact = onReact?.let { react -> { key, reacted -> react(message.messageId, key, reacted) } },
                        onEdit = changes?.takeIf { it.canEdit(message) }?.let { { it.onEdit(message) } },
                        onDelete = changes?.takeIf { it.canDelete(message) }?.let { { it.onDelete(message) } },
                        onOpenThread = onOpenThread?.let { open -> { open(message.messageId) } },
                        modifier = Modifier.animateItem(),
                    )
                }
                is ChatRow.Day -> DayHeading(row.epochDay, Modifier.animateItem())
                null -> Unit
            }
        }
        when (append) {
            is LoadState.Loading -> item(key = "older-loading") {
                Centered(Modifier.padding(12.dp)) { CircularProgressIndicator(Modifier.size(24.dp)) }
            }
            is LoadState.Error -> item(key = "older-error") {
                Centered(Modifier.padding(12.dp)) { LoadError(append.error, onRetry = rows::retry) }
            }
            else -> Unit
        }
    }
}

@Composable
private fun Centered(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Box(modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { content() }
}

@Composable
private fun LoadError(error: Throwable, onRetry: () -> Unit) {
    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.padding(horizontal = 24.dp)) {
        Text(
            stringResource(if ((error as? ApiException)?.code == ApiException.NETWORK) R.string.history_offline else R.string.history_failed),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        TextButton(onClick = onRetry) { Text(stringResource(R.string.retry)) }
    }
}

@Composable
private fun DayHeading(epochDay: Long, modifier: Modifier = Modifier) {
    Text(
        formatDay(epochDay),
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        modifier = modifier.fillMaxWidth().padding(vertical = 12.dp).semantics { heading() },
    )
}

/**
 * The frame of every message. An own message looks the same whether it is
 * shown from the queue or from the history, so the hand-over between them
 * changes nothing but its status icon.
 */
@Composable
private fun MessageFrame(
    maxWidth: Dp,
    modifier: Modifier = Modifier,
    message: Modifier = Modifier,
    // Anchored to the whole message, such as its menu.
    beside: @Composable () -> Unit = {},
    below: @Composable () -> Unit = {},
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Box {
            Column(
                Modifier.widthIn(max = maxWidth).then(message),
                content = content,
            )
            beside()
        }
        below()
    }
}

@Composable
private fun ConsoleMessage(
    item: MessageItem,
    stored: Map<String, FileEntity>,
    own: Boolean,
    maxWidth: Dp,
    highlighted: Boolean = false,
    onReact: ((key: String, reacted: Boolean) -> Unit)? = null,
    /** Starts editing the message; null where it cannot be edited. */
    onEdit: (() -> Unit)? = null,
    /** Deletes the message once confirmed; null where it cannot be deleted. */
    onDelete: (() -> Unit)? = null,
    /** Opens the thread of a root message; null where threads are not offered. */
    onOpenThread: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val message = item.message
    // A deleted message shows that it was, and nothing more (ADR 0016).
    val deleted = message.deleted
    val react = onReact.takeUnless { deleted }
    val edit = onEdit.takeUnless { deleted }
    val delete = onDelete.takeUnless { deleted }
    val reactions = remember(message.reactions, deleted) { if (deleted) emptyList() else Reactions.decode(message.reactions) }
    var picking by remember { mutableStateOf(false) }
    var confirming by remember { mutableStateOf(false) }
    val reactLabel = stringResource(R.string.reaction_add)
    val editLabel = stringResource(R.string.message_edit)
    val deleteLabel = stringResource(R.string.message_delete)
    val deletedText = stringResource(R.string.message_deleted)
    val editedText = stringResource(R.string.message_edited)
    val sender = when {
        own -> stringResource(R.string.sender_you)
        item.senderName != null -> item.senderName
        item.senderKnown -> stringResource(R.string.sender_deleted)
        else -> stringResource(R.string.sender_unknown)
    }
    val time = formatTime(message.createdAt, LocalLocale.current.platformLocale)
    val edited = message.editedAt != null && !deleted
    val attachments = if (deleted) 0 else message.attachmentCount
    val attachmentText = if (attachments > 0) pluralStringResource(R.plurals.attachments, attachments, attachments) else null
    val body = if (deleted) deletedText else message.text.takeIf { it.isNotEmpty() }
    val description = listOfNotNull("<$sender>", body, attachmentText, time, editedText.takeIf { edited }).joinToString(", ")
    val files = rememberMessageFiles(message.roomId, if (deleted) emptyList() else message.attachmentIds, stored)
    // The message speaks as one; its files are opened through its actions.
    val fileActions = if (deleted) emptyList() else fileAccessibilityActions(files)
    val frame = if (highlighted) modifier.then(Modifier.testTag(MESSAGE_HIGHLIGHTED_TAG)) else modifier
    val bubble = if (highlighted) {
        Modifier
            .background(MaterialTheme.colorScheme.secondaryContainer, RoundedCornerShape(8.dp))
            .padding(horizontal = 6.dp, vertical = 4.dp)
    } else {
        Modifier
    }

    // A long press, or the message's actions, open its menu: the reactions to
    // choose from, editing and deleting. Deleting asks first.
    val actions = fileActions + listOfNotNull(
        react?.let { CustomAccessibilityAction(reactLabel) { picking = true; true } },
        edit?.let { CustomAccessibilityAction(editLabel) { it(); true } },
        delete?.let { CustomAccessibilityAction(deleteLabel) { confirming = true; true } },
    )
    val menu = react != null || edit != null || delete != null
    val pressable = if (menu) Modifier.longPressBeforeChildren { picking = true } else Modifier

    MessageFrame(
        maxWidth,
        frame,
        message = bubble.then(pressable).clearAndSetSemantics {
            contentDescription = description
            if (actions.isNotEmpty()) customActions = actions
        },
        beside = {
            if (menu) {
                MessageMenu(
                    picking,
                    reactions,
                    onDismiss = { picking = false },
                    onToggle = react,
                    onEdit = edit,
                    onDelete = delete?.let { { confirming = true } },
                )
            }
            if (confirming && delete != null) {
                DeleteMessageDialog(
                    onConfirm = {
                        confirming = false
                        delete()
                    },
                    onDismiss = { confirming = false },
                )
            }
        },
        below = {
            ReactionChips(reactions, react)
            if (onOpenThread != null && message.threadRootId == null &&
                (message.deletedAt == null || item.visibleReplyCount > 0)
            ) {
                ThreadLink(
                    count = item.visibleReplyCount,
                    onOpen = onOpenThread,
                    modifier = Modifier.testTag(threadActionTag(message.sequence)),
                )
            }
        },
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Footer(time, own, if (own) Delivery.SENT else null, edited = edited)
            Text(
                "<$sender>",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (deleted) {
            Text(
                deletedText,
                style = MaterialTheme.typography.bodyLarge,
                fontStyle = FontStyle.Italic,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else {
            MessageFiles(files, maxWidth)
            if (message.text.isNotEmpty()) {
                Text(message.text, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurface)
            }
        }
    }
}

/** What the footer of an own message shows. */
private enum class Delivery { QUEUED, SENT, FAILED }

/**
 * The time and, for an own message, a status icon. Own messages keep the
 * icon's place even without one, so that the footer does not change width.
 */
@Composable
private fun Footer(time: String, own: Boolean, delivery: Delivery?, modifier: Modifier = Modifier, edited: Boolean = false) {
    Row(modifier, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(time, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (edited) {
            Text(
                stringResource(R.string.message_edited),
                style = MaterialTheme.typography.labelSmall,
                fontStyle = FontStyle.Italic,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (own) {
            Box(Modifier.size(STATUS_ICON_SIZE)) {
                when (delivery) {
                    Delivery.QUEUED -> StatusIcon(R.drawable.ic_schedule, MaterialTheme.colorScheme.onSurfaceVariant)
                    Delivery.SENT -> StatusIcon(R.drawable.ic_done, MaterialTheme.colorScheme.onSurfaceVariant)
                    Delivery.FAILED -> StatusIcon(R.drawable.ic_error, MaterialTheme.colorScheme.error)
                    null -> Unit
                }
            }
        }
    }
}

private val STATUS_ICON_SIZE = 14.dp

// Decorative: the message's description already names the state.
@Composable
private fun StatusIcon(icon: Int, tint: Color) {
    Icon(painterResource(icon), contentDescription = null, tint = tint, modifier = Modifier.size(STATUS_ICON_SIZE))
}

/**
 * A message of the outgoing queue. It opens a menu to copy its text; a
 * failed one also to send it again or delete it.
 */
@Composable
private fun OutgoingConsoleMessage(
    row: OutgoingRow,
    files: List<OutgoingFileEntity>,
    upload: UploadProgress?,
    maxWidth: Dp,
    onRetry: (String) -> Unit,
    onDelete: (String) -> Unit,
    onCancel: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val entity = row.entity
    val delivery = when {
        // It left the queue because it is stored.
        row.leftAt != null -> Delivery.SENT
        entity.state == OutgoingEntity.SENT -> Delivery.SENT
        entity.state == OutgoingEntity.FAILED -> Delivery.FAILED
        else -> Delivery.QUEUED
    }
    // A message sent at once never shows its clock, as in other messengers.
    var slow by remember(row.clientMessageId) {
        mutableStateOf(Handoff.clockDelay(entity.createdAt, System.currentTimeMillis()) == 0L)
    }
    if (delivery == Delivery.QUEUED && !slow) {
        LaunchedEffect(row.clientMessageId) {
            delay(Handoff.clockDelay(entity.createdAt, System.currentTimeMillis()))
            slow = true
        }
    }
    val failure = when {
        delivery != Delivery.FAILED -> null
        entity.error == OutgoingEntity.ERROR_NO_ACCESS -> stringResource(R.string.message_failed_no_access)
        entity.error == OutgoingEntity.ERROR_UPLOAD -> stringResource(R.string.message_failed_upload)
        entity.error == OutgoingEntity.ERROR_FILE -> stringResource(R.string.message_failed_file)
        entity.error == OutgoingEntity.ERROR_TOO_SLOW -> stringResource(R.string.message_failed_too_slow)
        else -> stringResource(R.string.message_failed_rejected)
    }
    // Never sent while a file waits for its upload, so it can be cancelled.
    val cancellable = row.leftAt == null && entity.state != OutgoingEntity.SENT && files.any { it.fileId == null }
    val shownFiles = rememberOutgoingFiles(entity.roomId, files, upload, uploading = delivery == Delivery.QUEUED)
    val state = failure ?: stringResource(if (delivery == Delivery.SENT) R.string.message_sent else R.string.message_queued)
    val time = formatTime(entity.createdAt, LocalLocale.current.platformLocale)
    val attachmentText = if (files.isNotEmpty()) pluralStringResource(R.plurals.attachments, files.size, files.size) else null
    val description = listOfNotNull("<${stringResource(R.string.sender_you)}>", entity.text.takeIf { it.isNotEmpty() }, attachmentText, time, state)
        .joinToString(", ")
    var menu by remember { mutableStateOf(false) }
    val actions = stringResource(R.string.message_actions)
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()

    MessageFrame(
        maxWidth = maxWidth,
        modifier = modifier,
        message = Modifier
            .clickable(onClickLabel = actions) { menu = true }
            .clearAndSetSemantics { contentDescription = description },
        beside = {
            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                if (failure != null) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.message_retry)) },
                        onClick = {
                            menu = false
                            onRetry(row.clientMessageId)
                        },
                    )
                }
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.message_copy)) },
                    onClick = {
                        menu = false
                        scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText(null, entity.text))) }
                    },
                )
                if (cancellable) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.message_cancel)) },
                        onClick = {
                            menu = false
                            onCancel(row.clientMessageId)
                        },
                    )
                }
                if (failure != null && !cancellable) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.message_delete)) },
                        onClick = {
                            menu = false
                            onDelete(row.clientMessageId)
                        },
                    )
                }
            }
        },
        below = {
            if (failure != null) {
                Text(
                    failure,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                    // The message's description already says it.
                    modifier = Modifier.padding(top = 2.dp, end = 4.dp).clearAndSetSemantics { },
                )
            }
        },
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Footer(time, own = true, if (delivery == Delivery.QUEUED && !slow) null else delivery)
            Text(
                "<${stringResource(R.string.sender_you)}>",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
            )
        }
        MessageFiles(shownFiles, maxWidth)
        if (entity.text.isNotEmpty()) {
            Text(entity.text, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurface)
        }
    }
}

private const val CONTENT_WIDTH = 1f
