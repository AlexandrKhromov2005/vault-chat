package io.github.alexandrkhromov2005.vaultchat.ui.chat

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLocale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.chat.MessageSearch
import io.github.alexandrkhromov2005.vaultchat.ui.auth.text

internal const val MESSAGE_SEARCH_QUERY_TAG = "message-search-query"
internal const val MESSAGE_SEARCH_PREFIX_TAG = "message-search-mode-prefix"
internal const val MESSAGE_SEARCH_PHRASE_TAG = "message-search-mode-phrase"
internal const val MESSAGE_SEARCH_SUBMIT_TAG = "message-search-submit"
internal const val MESSAGE_SEARCH_CLOSE_TAG = "message-search-close"
internal const val MESSAGE_SEARCH_STATUS_TAG = "message-search-status"
internal const val MESSAGE_SEARCH_LOADING_TAG = "message-search-loading"
internal const val MESSAGE_SEARCH_ERROR_TAG = "message-search-error"
internal const val MESSAGE_SEARCH_RETRY_TAG = "message-search-retry"
internal const val MESSAGE_SEARCH_MORE_TAG = "message-search-more"
internal const val MESSAGE_SEARCH_RESULTS_TAG = "message-search-results"
internal const val MESSAGE_HIGHLIGHTED_TAG = "message-highlighted"

internal fun messageSearchResultTag(sequence: Long) = "message-search-result-$sequence"

/** The search panel of an open plain room (docs/android/search.md). */
@Composable
internal fun MessageSearchPanel(
    state: MessageSearch.State,
    me: String,
    onQueryChange: (String) -> Unit,
    onModeChange: (MessageSearch.Mode) -> Unit,
    onSubmit: () -> Unit,
    onClose: () -> Unit,
    onRetry: () -> Unit,
    onMore: () -> Unit,
    onOpen: (Long) -> Unit,
) {
    val locale = LocalLocale.current.platformLocale
    Surface(color = MaterialTheme.colorScheme.surface, modifier = Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize().padding(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextField(
                    value = state.query,
                    onValueChange = onQueryChange,
                    placeholder = { Text(stringResource(R.string.message_search_hint)) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                    keyboardActions = KeyboardActions(onSearch = { onSubmit() }),
                    modifier = Modifier.weight(1f).testTag(MESSAGE_SEARCH_QUERY_TAG),
                )
                TextButton(onClick = onSubmit, modifier = Modifier.testTag(MESSAGE_SEARCH_SUBMIT_TAG)) {
                    Text(stringResource(R.string.message_search_submit))
                }
                IconButton(onClick = onClose, modifier = Modifier.testTag(MESSAGE_SEARCH_CLOSE_TAG)) {
                    Icon(painterResource(R.drawable.ic_close), contentDescription = stringResource(R.string.message_search_close))
                }
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                ModeButton(
                    text = stringResource(R.string.message_search_prefix),
                    selected = state.mode == MessageSearch.Mode.PREFIX,
                    tag = MESSAGE_SEARCH_PREFIX_TAG,
                    onClick = { onModeChange(MessageSearch.Mode.PREFIX) },
                )
                ModeButton(
                    text = stringResource(R.string.message_search_phrase),
                    selected = state.mode == MessageSearch.Mode.PHRASE,
                    tag = MESSAGE_SEARCH_PHRASE_TAG,
                    onClick = { onModeChange(MessageSearch.Mode.PHRASE) },
                )
            }
            if (state.searching) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                ) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                    Text(
                        stringResource(R.string.message_search_loading),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.testTag(MESSAGE_SEARCH_LOADING_TAG),
                    )
                }
            }
            state.error?.let { error ->
                Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
                    Text(
                        describe(error, ChatAction.MESSAGE_SEARCH).text(),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.testTag(MESSAGE_SEARCH_ERROR_TAG).semantics {
                            liveRegion = LiveRegionMode.Polite
                        },
                    )
                    TextButton(onClick = onRetry, modifier = Modifier.testTag(MESSAGE_SEARCH_RETRY_TAG)) {
                        Text(stringResource(R.string.retry))
                    }
                }
            }
            if (state.empty && state.error == null && !state.searching) {
                Text(
                    stringResource(R.string.message_search_empty),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.fillMaxWidth().padding(vertical = 16.dp).testTag(MESSAGE_SEARCH_STATUS_TAG),
                )
            }
            if (state.results.isNotEmpty()) {
                LazyColumn(Modifier.fillMaxWidth().weight(1f).testTag(MESSAGE_SEARCH_RESULTS_TAG)) {
                    items(state.results, key = { it.message.sequence }) { item ->
                        val message = item.message
                        val own = message.senderId == me
                        val sender = when {
                            own -> stringResource(R.string.sender_you)
                            item.senderName != null -> item.senderName
                            item.senderKnown -> stringResource(R.string.sender_deleted)
                            else -> stringResource(R.string.sender_unknown)
                        }
                        Column(
                            Modifier
                                .fillMaxWidth()
                                .testTag(messageSearchResultTag(message.sequence))
                                .clickable { onOpen(message.sequence) }
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    sender,
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.primary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    formatTime(message.createdAt, locale),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (message.text.isNotEmpty()) {
                                Text(
                                    message.text,
                                    style = MaterialTheme.typography.bodyLarge,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                            }
                        }
                    }
                }
            } else if (!state.searching) {
                Column(Modifier.fillMaxWidth().weight(1f)) {}
            }
            if (state.nextCursor.isNotEmpty() && state.error == null) {
                TextButton(
                    onClick = onMore,
                    enabled = !state.searching,
                    modifier = Modifier.testTag(MESSAGE_SEARCH_MORE_TAG),
                ) {
                    Text(stringResource(R.string.message_search_more))
                }
            }
        }
    }
}

@Composable
private fun ModeButton(text: String, selected: Boolean, tag: String, onClick: () -> Unit) {
    TextButton(
        onClick = onClick,
        modifier = Modifier.testTag(tag).semantics { this.selected = selected },
    ) {
        Text(
            text,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
