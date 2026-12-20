package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow

/** Which changes of ADR 0016 the client offers for a stored message. */
object MessageChangeRules {
    /** The edit window of the server, 48 hours, in microseconds like stored times. */
    const val EDIT_WINDOW_MICROS = 48L * 60 * 60 * 1_000_000

    fun canEdit(message: MessageEntity, room: RoomEntity, me: String, nowMicros: Long): Boolean = false

    fun canDelete(message: MessageEntity, room: RoomEntity, me: String): Boolean = false
}

/** Editing and deleting stored messages of one open room (docs/android/sync.md). */
class MessageEditor(
    private val scope: CoroutineScope,
    private val roomId: String,
    private val sync: ChatSync,
    /** The stored copy of a message of the room, as it changes. */
    private val stored: (messageId: String) -> Flow<MessageEntity?>,
) {
    /** The message being edited in the composer. */
    data class Editing(
        val messageId: String,
        val sequence: Long,
        /** The revision the next save starts from. */
        val revision: Long,
        /** The message's text as stored now. */
        val current: String,
        /** Whether the message has files, which allow empty text. */
        val hasFiles: Boolean,
        /** The message was deleted meanwhile and cannot be saved. */
        val deleted: Boolean = false,
        val saving: Boolean = false,
    )

    /** Why a change did not happen. */
    enum class Notice { CONFLICT, DELETED, EXPIRED, FORBIDDEN, REJECTED, FAILED, DELETE_FORBIDDEN, DELETE_FAILED }

    private val state = MutableStateFlow<Editing?>(null)
    val editing: StateFlow<Editing?> = state.asStateFlow()

    private val mutableNotices = MutableSharedFlow<Notice>(extraBufferCapacity = NOTICES)
    val notices: SharedFlow<Notice> = mutableNotices.asSharedFlow()

    fun start(message: MessageEntity) = Unit

    fun cancel() = Unit

    fun save(text: String, onDone: (Boolean) -> Unit) = onDone(false)

    fun delete(message: MessageEntity) = Unit

    private companion object {
        const val NOTICES = 8
    }
}
