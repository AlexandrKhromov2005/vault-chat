package io.github.alexandrkhromov2005.vaultchat.ui.chat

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
