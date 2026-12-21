package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class DeviceIdentityStorageTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val server = "https://vault.example"
    private val otherServer = "https://other.example"
    private val userId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val otherUserId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

    @Test
    fun identitiesLiveUnderNoBackupFilesDirWithDistinctPerAccountAliases() {
        val directory = DeviceIdentityStorage.directory(context)
        assertEquals(context.noBackupFilesDir.canonicalFile, directory.parentFile.canonicalFile)

        assertEquals(
            DeviceIdentityStorage.keyAlias(server, userId),
            DeviceIdentityStorage.keyAlias(server, userId),
        )
        val aliases = setOf(
            DeviceIdentityStorage.keyAlias(server, userId),
            DeviceIdentityStorage.keyAlias(server, otherUserId),
            DeviceIdentityStorage.keyAlias(otherServer, userId),
        )
        assertEquals(3, aliases.size)
        assertTrue(aliases.all { it.startsWith("vault-chat-device-") })

        val first = DeviceIdentityStorage.forAccount(context, server, userId)
        val second = DeviceIdentityStorage.forAccount(context, server, otherUserId)
        assertEquals(directory, first.identityFile.parentFile)
        assertEquals(directory.parentFile.canonicalFile, first.identityFile.parentFile.parentFile.canonicalFile)
        assertNotEquals(first.identityFile.name, second.identityFile.name)

        try {
            DeviceIdentityStorage.forAccount(context, server, userId.uppercase())
            fail("uppercase account accepted")
        } catch (_: IllegalArgumentException) {
        }
        try {
            DeviceIdentityStorage.keyAlias("", userId)
            fail("empty server accepted")
        } catch (_: IllegalArgumentException) {
        }
    }
}
