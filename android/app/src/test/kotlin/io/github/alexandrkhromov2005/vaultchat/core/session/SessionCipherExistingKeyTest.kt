package io.github.alexandrkhromov2005.vaultchat.core.session

import org.junit.Assert.*
import org.junit.Test

class SessionCipherExistingKeyTest {
    @Test fun unsupportedCipherCannotFallBackToProvisioningEncryption() {
        var encryptCalls = 0
        var decryptCalls = 0
        var destroyCalls = 0
        val cipher: SessionCipher = object : SessionCipher {
            override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
                encryptCalls++
                return byteArrayOf(1)
            }
            override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
                decryptCalls++
                return byteArrayOf(2)
            }
            override fun destroyKey() { destroyCalls++ }
        }
        try {
            cipher.encryptExisting(byteArrayOf(3), byteArrayOf(4))
            fail("unsupported existing-key encryption succeeded")
        } catch (_: UnreadableSessionException) { }
        assertEquals(0, encryptCalls)
        assertEquals(0, decryptCalls)
        assertEquals(0, destroyCalls)
        assertArrayEquals(byteArrayOf(1), cipher.encrypt(byteArrayOf(3), byteArrayOf(4)))
        assertEquals(1, encryptCalls)
    }
}
