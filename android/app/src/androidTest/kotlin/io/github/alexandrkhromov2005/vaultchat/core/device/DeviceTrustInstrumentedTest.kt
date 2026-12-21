package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.alexandrkhromov2005.vaultchat.core.session.KeystoreSessionCipher
import java.io.File
import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DeviceTrustInstrumentedTest {
    @Test fun packagedRustAndKeystoreSurviveReopen() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val user = UUID.randomUUID().toString()
        val device = UUID.randomUUID().toString()
        val root = File(context.noBackupFilesDir, "test-trust-$user")
        val alias = "vault-chat-test-trust-$user"
        fun open() = TrustStore(root, "https://vault.example", user, user, KeystoreSessionCipher(alias))
        try {
            val publicKey = DeviceIdentityCrypto.derivePublicKey(ByteArray(32) { 1 }).toHexString()
            val entry = """{"device_id":"$device","public_key":"$publicKey","revoked":false}"""
            val state = """{"user_id":"$user","version":1,"entries":[$entry],"challenge_tombstones":[]}"""
            assertEquals(state, NativeTrust.bootstrap(state))
            val snapshot = DeviceTrustSnapshot(DeviceTrustAccepted(state, 1uL), null)
            open().compareAndWrite(DeviceTrustSnapshot(null, null), snapshot)
            assertEquals(snapshot, open().load())
            val file = open().file
            val bytes = file.readBytes()
            assertFalse(bytes.decodeToString().contains(user))
            bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
            file.writeBytes(bytes)
            assertTrue(runCatching { open().load() }.exceptionOrNull() is DeviceTrustStorageException)
        } finally {
            root.deleteRecursively()
            KeystoreSessionCipher(alias).destroyKey()
        }
    }
}
