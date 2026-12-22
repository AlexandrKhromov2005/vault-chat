package io.github.alexandrkhromov2005.vaultchat.ui.chat

import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.chat.Reaction
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity

/**
 * The changes of ADR 0016 that the conversation offers for its stored
 * messages: which ones may be edited or deleted, and what doing so does.
 */
class MessageChanges(
    val canEdit: (MessageEntity) -> Boolean,
    val canDelete: (MessageEntity) -> Boolean,
    val onEdit: (MessageEntity) -> Unit,
    /** Called once the user has confirmed the deletion. */
    val onDelete: (MessageEntity) -> Unit,
)

/**
 * The menu of a stored message, anchored to it: the reactions to choose
 * from, then editing and deleting where they are offered.
 */
@Composable
internal fun MessageMenu(
    expanded: Boolean,
    reactions: List<Reaction>,
    onDismiss: () -> Unit,
    onToggle: ((key: String, reacted: Boolean) -> Unit)?,
    onEdit: (() -> Unit)?,
    onDelete: (() -> Unit)?,
) {
    DropdownMenu(expanded = expanded, onDismissRequest = onDismiss) {
        if (onToggle != null) ReactionRow(reactions, onDismiss, onToggle)
        if (onEdit != null) {
            DropdownMenuItem(
                text = { Text(stringResource(R.string.message_edit)) },
                leadingIcon = { Icon(painterResource(R.drawable.ic_edit), contentDescription = null) },
                onClick = {
                    onDismiss()
                    onEdit()
                },
            )
        }
        if (onDelete != null) {
            DropdownMenuItem(
                text = { Text(stringResource(R.string.message_delete)) },
                leadingIcon = { Icon(painterResource(R.drawable.ic_close), contentDescription = null) },
                onClick = {
                    onDismiss()
                    onDelete()
                },
            )
        }
    }
}

/** Asks before a message is deleted for everyone. */
@Composable
internal fun DeleteMessageDialog(onConfirm: () -> Unit, onDismiss: () -> Unit) {
    ConfirmDialog(
        title = stringResource(R.string.message_delete_title),
        text = stringResource(R.string.message_delete_text),
        confirm = stringResource(R.string.message_delete),
        onConfirm = onConfirm,
        onDismiss = onDismiss,
    )
}
