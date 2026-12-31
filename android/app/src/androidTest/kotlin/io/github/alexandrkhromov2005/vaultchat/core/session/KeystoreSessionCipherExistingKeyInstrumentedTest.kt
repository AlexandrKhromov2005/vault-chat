package io.github.alexandrkhromov2005.vaultchat.core.session

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.KeyStore
import java.util.UUID
import javax.crypto.AEADBadTagException
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class KeystoreSessionCipherExistingKeyInstrumentedTest {
    @Test fun existingOnlySealingNeverCreatesOrReplacesAlias() {
        val alias = "vault-chat-test-existing-seal-${UUID.randomUUID()}"
        val cipher: SessionCipher = KeystoreSessionCipher(alias)
        val plaintext = "synthetic observation".encodeToByteArray()
        val provisionAad = "fixture/initial/v1".encodeToByteArray()
        val sealAad = "fixture/existing/v1".encodeToByteArray()
        fun present() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(alias)
        fun expectMissing(operation: () -> ByteArray) {
            try {
                operation()
                fail("missing alias was accepted")
            } catch (_: UnreadableSessionException) { }
            assertFalse(present())
        }
        try {
            assertFalse(present())
            expectMissing { cipher.encryptExisting(plaintext, sealAad) }
            // Ordinary encryption remains able to provision a new alias.
            val provisioned = cipher.encrypt(plaintext, provisionAad)
            assertTrue(present())
            val reopened: SessionCipher = KeystoreSessionCipher(alias)
            val a = reopened.encryptExisting(plaintext, sealAad)
            val b = reopened.encryptExisting(plaintext, sealAad)
            assertArrayEquals(plaintext, reopened.decrypt(provisioned, provisionAad))
            assertArrayEquals(plaintext, reopened.decrypt(a, sealAad))
            assertArrayEquals(plaintext, reopened.decrypt(b, sealAad))
            assertFalse(a.copyOfRange(0, 12).contentEquals(b.copyOfRange(0, 12)))
            try {
                reopened.decrypt(a, provisionAad)
                fail("wrong associated data accepted")
            } catch (_: AEADBadTagException) { }
            reopened.destroyKey()
            assertFalse(present())
            expectMissing { reopened.encryptExisting(plaintext, sealAad) }
            expectMissing { reopened.decrypt(a, sealAad) }
            expectMissing { reopened.decrypt(provisioned, provisionAad) }
        } finally {
            cipher.destroyKey() // Unique synthetic alias only.
        }
    }
}
