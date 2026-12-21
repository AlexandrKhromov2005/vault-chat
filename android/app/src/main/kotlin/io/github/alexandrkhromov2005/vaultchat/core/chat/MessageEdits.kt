package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomEntity
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

/**
 * Which changes of ADR 0016 the client offers for a stored message. They only
 * decide what the menu shows: the server checks again, and its window runs
 * on its own clock.
 */
object MessageChangeRules {
    /** The edit window of the server, 48 hours, in microseconds like stored times. */
    const val EDIT_WINDOW_MICROS = 48L * 60 * 60 * 1_000_000

    /** The sender edits a message of a plain room, until it is deleted or the window closes. */
    fun canEdit(message: MessageEntity, room: RoomEntity, me: String, nowMicros: Long): Boolean =
        room.encryptionMode == PLAIN && message.senderId == me && !message.deleted &&
            nowMicros - message.createdAt <= EDIT_WINDOW_MICROS

    /** The sender deletes a message of a plain room at any time, and so does the owner of a channel. */
    fun canDelete(message: MessageEntity, room: RoomEntity, me: String): Boolean =
        room.encryptionMode == PLAIN && !message.deleted &&
            (message.senderId == me || (room.kind == RoomEntity.CHANNEL && room.ownerId == me))

    private const val PLAIN = "plain"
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

    // Follows the stored copy of the message being edited.
    @Volatile
    private var watching: Job? = null

    // Messages this screen is deleting: their tombstone is no news to the user.
    private val deleting: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /**
     * Starts editing a stored message in place of a new one. The text it
     * shows follows the stored copy, but a save still starts from the
     * revision the user saw, so that another device's edit is not
     * overwritten unseen. Starting the same message again keeps the captured
     * revision and the text being edited. A save under way keeps its editing
     * until it is answered, so that no second save of the same revision races it.
     */
    fun start(message: MessageEntity) {
        if (message.roomId != roomId || message.deleted || state.value?.saving == true) return
        if (state.value?.messageId == message.messageId) return
        watching?.cancel()
        state.value = Editing(message.messageId, message.sequence, message.revision, message.text, message.attachments.isNotEmpty())
        watching = scope.launch {
            stored(message.messageId).collect { copy ->
                if (copy == null) return@collect
                if (copy.deleted) {
                    markDeleted(copy.messageId)
                } else {
                    state.update { if (it?.messageId == copy.messageId) it.copy(current = copy.text) else it }
                }
            }
        }
    }

    /**
     * Ends editing without saving; the composer gets its draft back. A save
     * under way is not cancelled: it may have reached the server, and its
     * answer decides whether editing ends or keeps the text.
     */
    fun cancel() {
        val before = state.getAndUpdate { if (it?.saving == true) it else null }
        if (before == null || before.saving) return
        watching?.cancel()
        watching = null
    }

    /**
     * Saves [text] as the edited message's new text and reports whether
     * editing ended. Unchanged text ends it without a request. A failure
     * keeps editing and the text, and says why (ADR 0016): another edit came
     * first, the message was deleted, its window closed, or it could not be
     * saved now. Nothing is queued: the user decides whether to try again.
     * Once editing has ended, such as by deleting the message here, there is
     * no text left to keep and a failure says nothing.
     */
    fun save(text: String, onDone: (Boolean) -> Unit) {
        val editing = state.value
        if (editing == null || editing.saving) return onDone(false)
        if (editing.deleted) {
            mutableNotices.tryEmit(Notice.DELETED)
            return onDone(false)
        }
        if (text == editing.current) {
            finish(editing.messageId)
            return onDone(true)
        }
        state.update { if (it?.messageId == editing.messageId) it.copy(saving = true) else it }
        scope.launch {
            var notice: Notice? = null
            val ended = try {
                // Null: the room is gone, and so is the conversation.
                sync.editMessage(roomId, editing.messageId, text, editing.revision)
                true
            } catch (e: CancellationException) {
                throw e
            } catch (e: ApiException) {
                notice = refused(editing, e)
                false
            } catch (e: Exception) {
                // The database failed; the server may have the edit, which
                // the next save with the same text repeats.
                notice = Notice.FAILED
                false
            }
            if (ended) {
                finish(editing.messageId)
            } else {
                val after = state.updateAndGet { if (it?.messageId == editing.messageId) it.copy(saving = false) else it }
                if (after?.messageId == editing.messageId) notice?.let(mutableNotices::tryEmit)
            }
            onDone(ended)
        }
    }

    // Why the server refused the edit, or null when a deletion was said already.
    private suspend fun refused(editing: Editing, e: ApiException): Notice? = when {
        e.status == 409 && e.code == CONFLICT -> {
            // Shown as it is now; the next save starts from it, knowingly.
            val copy = reread(editing)
            if (copy != null && !copy.deleted) {
                state.update {
                    if (it?.messageId == editing.messageId) it.copy(revision = copy.revision, current = copy.text) else it
                }
            }
            if (copy?.deleted == true) null else Notice.CONFLICT
        }
        // Deleted, or the window closed; an encrypted room never offers editing.
        e.status == 409 -> if (reread(editing)?.deleted == true || state.value?.deleted == true) null else Notice.EXPIRED
        e.status == 403 -> Notice.FORBIDDEN
        e.status == 400 || e.status == 413 -> Notice.REJECTED
        else -> Notice.FAILED
    }

    // The stored copy after reading the message again, or null if that failed;
    // a tombstone marks editing as deleted.
    private suspend fun reread(editing: Editing): MessageEntity? {
        val copy = try {
            sync.rereadMessage(roomId, editing.sequence, editing.messageId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        }
        if (copy?.deleted == true) markDeleted(copy.messageId)
        return copy
    }

    // Says once that the message being edited was deleted, unless the user did.
    private fun markDeleted(messageId: String) {
        val before = state.getAndUpdate { if (it?.messageId == messageId) it.copy(deleted = true) else it }
        if (before?.messageId == messageId && !before.deleted && messageId !in deleting) mutableNotices.tryEmit(Notice.DELETED)
    }

    private fun finish(messageId: String) {
        val before = state.getAndUpdate { if (it?.messageId == messageId) null else it }
        if (before?.messageId == messageId) {
            watching?.cancel()
            watching = null
        }
    }

    /**
     * Deletes a stored message for everyone, once the user has confirmed it;
     * editing it ends. A failure says why and changes nothing; when the answer
     * is lost, the message is read again first, since the server may have
     * deleted it.
     */
    fun delete(message: MessageEntity) {
        if (message.roomId != roomId || message.deleted) return
        deleting += message.messageId
        scope.launch {
            try {
                val notice = try {
                    sync.deleteMessage(roomId, message.messageId)
                    null
                } catch (e: CancellationException) {
                    throw e
                } catch (e: ApiException) {
                    when {
                        e.status == 403 -> Notice.DELETE_FORBIDDEN
                        // Refused: nothing was deleted. A server timeout (408)
                        // leaves the outcome unknown, like a lost answer.
                        e.status in 400..499 && e.status != 408 -> Notice.DELETE_FAILED
                        else -> if (deletedMeanwhile(message)) null else Notice.DELETE_FAILED
                    }
                } catch (e: Exception) {
                    // The database failed after the server answered.
                    if (deletedMeanwhile(message)) null else Notice.DELETE_FAILED
                }
                if (notice == null) finish(message.messageId) else mutableNotices.tryEmit(notice)
            } finally {
                deleting -= message.messageId
            }
        }
    }

    // The answer did not come, or came broken, but the deletion may have
    // taken place: the message read again says, before a failure is shown
    // that its event would contradict.
    private suspend fun deletedMeanwhile(message: MessageEntity): Boolean = try {
        sync.rereadMessage(roomId, message.sequence, message.messageId)?.deleted == true
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        false
    }

    private companion object {
        const val NOTICES = 8
        const val CONFLICT = "conflict"
    }
}
