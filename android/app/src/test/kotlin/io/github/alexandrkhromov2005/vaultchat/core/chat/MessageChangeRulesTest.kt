package io.github.alexandrkhromov2005.vaultchat.core.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.db.MessageEntity
import io.github.alexandrkhromov2005.vaultchat.core.chat.db.RoomEntity
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** What the menu of a stored message offers (ADR 0016); the server decides again. */
class MessageChangeRulesTest {
    private val me = "00000000-0000-4000-8000-0000000000aa"
    private val bob = "00000000-0000-4000-8000-0000000000bb"
    private val created = 1_800_000_000_000_000L

    private fun room(kind: String = RoomEntity.CHANNEL, owner: String? = bob, mode: String = "plain") =
        RoomEntity("r-1", kind, "room", owner, false, 0, null, null, 0, encryptionMode = mode)

    private fun message(sender: String = me, deletedAt: Long? = null) =
        MessageEntity("r-1", 1, "m-1", sender, "c-1", "text", attachments = "", createdAt = created, revision = if (deletedAt != null) 1 else 0, deletedAt = deletedAt)

    private fun canEdit(message: MessageEntity, room: RoomEntity, after: Long = 0) =
        MessageChangeRules.canEdit(message, room, me, created + after)

    @Test
    fun onlyTheSenderEditsAPlainMessageWithinTheWindow() {
        assertTrue(canEdit(message(), room()))
        assertTrue(canEdit(message(), room(), after = MessageChangeRules.EDIT_WINDOW_MICROS))
        assertFalse(canEdit(message(), room(), after = MessageChangeRules.EDIT_WINDOW_MICROS + 1))
        assertFalse(canEdit(message(sender = bob), room(owner = me)))
        assertFalse(canEdit(message(deletedAt = created + 1), room()))
        assertFalse(canEdit(message(), room(mode = "e2ee_v1")))
    }

    @Test
    fun theSenderDeletesAndSoDoesTheOwnerOfAChannel() {
        assertTrue(MessageChangeRules.canDelete(message(), room(), me))
        // The window does not apply to deletion.
        assertTrue(MessageChangeRules.canDelete(message(), room(kind = RoomEntity.DIRECT, owner = null), me))
        assertTrue(MessageChangeRules.canDelete(message(sender = bob), room(owner = me), me))
        assertFalse(MessageChangeRules.canDelete(message(sender = bob), room(), me))
        assertFalse(MessageChangeRules.canDelete(message(sender = bob), room(kind = RoomEntity.DIRECT, owner = me), me))
        assertFalse(MessageChangeRules.canDelete(message(deletedAt = created + 1), room(), me))
        assertFalse(MessageChangeRules.canDelete(message(), room(mode = "e2ee_v1"), me))
    }
}
