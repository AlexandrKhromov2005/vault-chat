package io.github.alexandrkhromov2005.vaultchat.ui.chat

import io.github.alexandrkhromov2005.vaultchat.core.chat.ConnectionStatus
import org.junit.Assert.assertEquals
import org.junit.Test

class RoomsPresentationTest {
    @Test
    fun initialDatabaseAndServerSyncAreNotAnEmptyAccount() {
        assertEquals(RoomsPresentation.LOADING, roomsPresentation(null, ConnectionStatus.CONNECTING, false, false, 0))
        assertEquals(RoomsPresentation.LOADING, roomsPresentation(0, ConnectionStatus.CONNECTING, false, false, 0))
        assertEquals(RoomsPresentation.LOADING, roomsPresentation(0, ConnectionStatus.ONLINE, false, false, 0))
        assertEquals(RoomsPresentation.LOADING, roomsPresentation(0, ConnectionStatus.UPDATING, true, false, 0))
        assertEquals(RoomsPresentation.EMPTY, roomsPresentation(0, ConnectionStatus.ONLINE, false, false, 1))
    }

    @Test
    fun offlineOrFailedSyncShowsRetryNotEmpty() {
        assertEquals(RoomsPresentation.UNAVAILABLE, roomsPresentation(0, ConnectionStatus.OFFLINE, false, false, 1))
        assertEquals(RoomsPresentation.UNAVAILABLE, roomsPresentation(0, ConnectionStatus.UNREACHABLE, false, false, 0))
        assertEquals(RoomsPresentation.UNAVAILABLE, roomsPresentation(0, ConnectionStatus.ONLINE, false, true, 0))
        assertEquals(RoomsPresentation.LOADING, roomsPresentation(0, ConnectionStatus.UPDATING, true, false, 0))
        assertEquals(RoomsPresentation.EMPTY, roomsPresentation(0, ConnectionStatus.ONLINE, false, false, 1))
    }

    @Test
    fun cachedRoomsRemainUsableDuringOfflineOrFailedRefresh() {
        for (connection in ConnectionStatus.entries) {
            assertEquals(RoomsPresentation.CONTENT, roomsPresentation(2, connection, false, true, 0))
            assertEquals(RoomsPresentation.CONTENT, roomsPresentation(2, connection, true, false, 1))
        }
    }
}
