package io.github.alexandrkhromov2005.vaultchat.ui.chat

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLocale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.chat.MAX_TEXT_CODE_POINTS
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageText
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageThreads
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException

internal const val THREAD_DIALOG_TAG = "message-thread"
internal const val THREAD_CLOSE_TAG = "message-thread-close"
internal const val THREAD_COMPOSER_TAG = "message-thread-composer"
internal const val THREAD_SEND_TAG = "message-thread-send"
internal const val THREAD_RETRY_SEND_TAG = "message-thread-retry-send"
internal const val THREAD_OLDER_TAG = "message-thread-older"
internal const val THREAD_RETRY_TAG = "message-thread-retry"
internal const val THREAD_LOADING_TAG = "message-thread-loading"
internal const val THREAD_ERROR_TAG = "message-thread-error"
internal const val THREAD_EMPTY_TAG = "message-thread-empty"
internal fun threadMessageTag(messageId: String) = "message-thread-message-$messageId"
internal fun threadActionTag(sequence: Long) = "thread-open-$sequence"

/** The action and reply count on a root of the room feed. */
@Composable
internal fun ThreadLink(count: Long, onOpen: () -> Unit, modifier: Modifier = Modifier) {
    val color = MaterialTheme.colorScheme.primary
    TextButton(
        onClick = onOpen,
        modifier = modifier,
        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
    ) {
        Text(
            stringResource(R.string.thread_reply),
            style = MaterialTheme.typography.labelMedium,
            color = color,
        )
        if (count > 0) {
            Text(
                " · ",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                replyCountText(count),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun replyCountText(count: Long): String {
    val quantity = count.coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
    return pluralStringResource(R.plurals.thread_replies, quantity, count)
}

/**
 * A message thread of an open plain room (docs/adr/0017-message-threads.md).
 * Roots and replies come from [MessageThreads.State], which already serializes
 * stored and page data; this dialog only presents them in room order.
 */
@Composable
internal fun MessageThreadDialog(
    state: MessageThreads.State,
    me: String,
    onDismiss: () -> Unit,
    onLoadOlder: () -> Unit,
    onRetry: () -> Unit,
    onComposerChange: (String) -> Unit,
    onSend: () -> Unit,
    onRetrySend: () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            color = MaterialTheme.colorScheme.surface,
            modifier = Modifier.fillMaxSize().testTag(THREAD_DIALOG_TAG),
        ) {
            Column(Modifier.fillMaxSize().imePadding()) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    IconButton(
                        onClick = onDismiss,
                        modifier = Modifier.testTag(THREAD_CLOSE_TAG),
                    ) {
                        Icon(
                            painterResource(R.drawable.ic_close),
                            contentDescription = stringResource(R.string.thread_close),
                        )
                    }
                    Text(
                        stringResource(R.string.thread_title),
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                }
                Box(Modifier.fillMaxWidth().weight(1f)) {
                    val root = state.root
                    when {
                        root == null && state.error != null && !state.loading -> Centered {
                            ThreadLoadError(state.error, onRetry)
                        }
                        root == null -> Centered {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                CircularProgressIndicator(Modifier.testTag(THREAD_LOADING_TAG))
                                Text(
                                    stringResource(R.string.thread_loading),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(top = 12.dp),
                                )
                            }
                        }
                        else -> ThreadTimeline(
                            state = state,
                            root = root,
                            me = me,
                            onLoadOlder = onLoadOlder,
                            onRetry = onRetry,
                        )
                    }
                }
                if (state.root != null) {
                    ThreadComposer(
                        state = state,
                        onComposerChange = onComposerChange,
                        onSend = onSend,
                        onRetrySend = onRetrySend,
                    )
                }
            }
        }
    }
}

@Composable
private fun ThreadTimeline(
    state: MessageThreads.State,
    root: MessageEntity,
    me: String,
    onLoadOlder: () -> Unit,
    onRetry: () -> Unit,
) {
    val listState = rememberLazyListState()
    val replies = remember(state.replies) { state.replies.sortedBy { it.sequence } }
    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
    ) {
        item(key = "root-${root.messageId}") {
            ThreadMessage(root, me, root = true, modifier = Modifier.fillMaxWidth())
        }
        if (state.loading) {
            item(key = "loading") {
                Centered(Modifier.padding(vertical = 6.dp)) {
                    CircularProgressIndicator(
                        Modifier.size(22.dp).testTag(THREAD_LOADING_TAG),
                        strokeWidth = 2.dp,
                    )
                }
            }
        }
        if (state.error != null) {
            item(key = "load-error") {
                ThreadLoadError(state.error, onRetry)
            }
        } else if (state.loadingOlder) {
            item(key = "older-loading") {
                Centered(Modifier.padding(vertical = 6.dp)) {
                    CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.dp)
                }
            }
        } else if (state.nextCursor.isNotEmpty()) {
            item(key = "older") {
                Centered(Modifier.padding(vertical = 2.dp)) {
                    TextButton(
                        onClick = onLoadOlder,
                        modifier = Modifier.testTag(THREAD_OLDER_TAG),
                    ) {
                        Text(stringResource(R.string.thread_load_older))
                    }
                }
            }
        }
        if (replies.isEmpty() && !state.loading && state.error == null) {
            item(key = "empty") {
                Centered(Modifier.padding(vertical = 16.dp)) {
                    Text(
                        stringResource(R.string.thread_empty),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.testTag(THREAD_EMPTY_TAG),
                    )
                }
            }
        }
        items(replies, key = { "reply-${it.messageId}" }) { reply ->
            ThreadMessage(
                message = reply,
                me = me,
                root = false,
                modifier = Modifier.fillMaxWidth().padding(start = 16.dp),
            )
        }
    }
}

@Composable
private fun ThreadMessage(
    message: MessageEntity,
    me: String,
    root: Boolean,
    modifier: Modifier = Modifier,
) {
    val locale = LocalLocale.current.platformLocale
    val sender = if (message.senderId == me) {
        stringResource(R.string.sender_you)
    } else {
        stringResource(R.string.sender_unknown)
    }
    val time = formatTime(message.createdAt, locale)
    val background = if (root) MaterialTheme.colorScheme.surfaceContainerLow else Color.Transparent
    Column(
        modifier = modifier
            .testTag(threadMessageTag(message.messageId))
            .background(background, RoundedCornerShape(8.dp))
            .padding(horizontal = 8.dp, vertical = 6.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                sender,
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false),
            )
            Text(
                time,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 8.dp),
            )
        }
        if (message.deletedAt != null) {
            Text(
                stringResource(R.string.thread_message_deleted),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontStyle = FontStyle.Italic,
                modifier = Modifier.padding(top = 4.dp),
            )
        } else {
            if (message.attachmentCount > 0) {
                Text(
                    pluralStringResource(R.plurals.attachments, message.attachmentCount, message.attachmentCount),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
            if (message.text.isNotEmpty()) {
                Text(
                    message.text,
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
        }
    }
}

@Composable
private fun ThreadLoadError(error: ApiException, onRetry: () -> Unit) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.padding(vertical = 8.dp),
    ) {
        Text(
            threadErrorText(error),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error,
            textAlign = TextAlign.Center,
            modifier = Modifier.testTag(THREAD_ERROR_TAG).semantics {
                liveRegion = LiveRegionMode.Polite
            },
        )
        TextButton(onClick = onRetry, modifier = Modifier.testTag(THREAD_RETRY_TAG)) {
            Text(stringResource(R.string.retry))
        }
    }
}

@Composable
private fun ThreadComposer(
    state: MessageThreads.State,
    onComposerChange: (String) -> Unit,
    onSend: () -> Unit,
    onRetrySend: () -> Unit,
) {
    val problem = MessageText.check(state.composer)
    val length = MessageText.length(state.composer)
    val editable = state.plain && state.root != null && !state.tombstone
    val sendable = state.canSend && problem == null
    Surface(color = MaterialTheme.colorScheme.surfaceContainer) {
        Column(
            Modifier.fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
                .padding(vertical = 6.dp),
        ) {
            state.sendError?.let { error ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp),
                ) {
                    Text(
                        threadErrorText(error),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.weight(1f).semantics {
                            liveRegion = LiveRegionMode.Polite
                        },
                    )
                    TextButton(
                        onClick = onRetrySend,
                        enabled = state.canSend,
                        modifier = Modifier.testTag(THREAD_RETRY_SEND_TAG),
                    ) {
                        Text(stringResource(R.string.thread_send_retry))
                    }
                }
            }
            Row(
                verticalAlignment = Alignment.Bottom,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp),
            ) {
                Column(Modifier.weight(1f)) {
                    TextField(
                        value = state.composer,
                        onValueChange = {
                            onComposerChange(it.replace("\r\n", "\n").replace('\r', '\n'))
                        },
                        enabled = editable,
                        placeholder = {
                            Text(
                                stringResource(
                                    if (state.tombstone) R.string.thread_composer_tombstone else R.string.thread_composer_hint,
                                ),
                            )
                        },
                        maxLines = 6,
                        shape = RoundedCornerShape(0.dp),
                        colors = TextFieldDefaults.colors(
                            focusedIndicatorColor = Color.Transparent,
                            unfocusedIndicatorColor = Color.Transparent,
                            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainer,
                            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainer,
                        ),
                        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences),
                        modifier = Modifier.fillMaxWidth().testTag(THREAD_COMPOSER_TAG),
                    )
                    val hint = when {
                        state.tombstone -> stringResource(R.string.thread_tombstone_hint)
                        !state.plain -> stringResource(R.string.thread_unavailable)
                        problem == MessageText.Problem.INVALID_CHARACTER -> stringResource(R.string.composer_invalid)
                        length > MAX_TEXT_CODE_POINTS - 200 ->
                            stringResource(R.string.composer_too_long, length, MAX_TEXT_CODE_POINTS)
                        else -> null
                    }
                    if (hint != null) {
                        Text(
                            hint,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (problem != null && !state.tombstone) {
                                MaterialTheme.colorScheme.error
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                            modifier = Modifier.padding(start = 16.dp, top = 2.dp),
                        )
                    }
                }
                IconButton(
                    onClick = onSend,
                    enabled = sendable,
                    modifier = Modifier.testTag(THREAD_SEND_TAG),
                ) {
                    Icon(
                        painterResource(R.drawable.ic_send),
                        contentDescription = stringResource(R.string.composer_send),
                        tint = if (sendable) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun Centered(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Box(modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { content() }
}

@Composable
private fun threadErrorText(error: ApiException): String = when {
    error.code == ApiException.NETWORK -> stringResource(R.string.chat_error_network)
    error.code == ApiException.INVALID_RESPONSE -> stringResource(R.string.chat_error_invalid)
    error.code == ApiException.LOCAL -> stringResource(R.string.chat_error_local)
    error.status == 429 -> error.retryAfterSeconds
        ?.let { stringResource(R.string.error_rate_limited_for, it) }
        ?: stringResource(R.string.error_rate_limited)
    error.status == 404 -> stringResource(R.string.chat_error_no_access)
    error.status == 403 -> stringResource(R.string.error_forbidden)
    error.status == 409 -> stringResource(R.string.thread_unavailable)
    error.status == 400 -> stringResource(R.string.chat_error_invalid_input)
    error.status == 503 || error.status == 504 || error.status == 408 -> stringResource(R.string.error_unavailable)
    else -> stringResource(R.string.error_unexpected, error.status)
}
