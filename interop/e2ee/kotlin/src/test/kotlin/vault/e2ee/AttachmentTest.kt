package vault.e2ee

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import uniffi.vault_e2ee.openAttachment
import uniffi.vault_e2ee.sealAttachment

class AttachmentTest {
    private val room = "11".repeat(16)
    private val group = "22".repeat(16)
    private val device = "33".repeat(16)
    private val content = "44".repeat(16)
    private val ids = listOf(room, group, device, content)
    private val plaintext = "synthetic attachment plaintext".toByteArray(Charsets.UTF_8)
    private val maxPlaintext = 10 * 1024 * 1024 - 29

    private fun seal(data: ByteArray = plaintext, bindings: List<String> = ids) =
        sealAttachment(bindings[0], bindings[1], bindings[2], bindings[3], data)

    private fun open(key: ByteArray, ciphertext: ByteArray, bindings: List<String> = ids) =
        openAttachment(bindings[0], bindings[1], bindings[2], bindings[3], key, ciphertext)

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun assertCiphertextSizeError(block: () -> Unit) {
        val error = assertFailsWith<Exception>(block = block)
        assertTrue(error.message.orEmpty().contains("invalid ciphertext size"))
    }

    @Test
    fun roundTripVersionAndRandomGeneration() {
        val sealed = seal()
        assertEquals(16, sealed.key.size)
        assertEquals(plaintext.size + 29, sealed.ciphertext.size)
        assertEquals(1, sealed.ciphertext[0].toInt())
        assertContentEquals(plaintext, open(sealed.key, sealed.ciphertext))
        assertContentEquals(plaintext, open(sealed.key, sealed.ciphertext))

        val again = seal()
        assertNotEquals(hex(sealed.key), hex(again.key))
        assertFalse(sealed.ciphertext.copyOfRange(1, 13).contentEquals(again.ciphertext.copyOfRange(1, 13)))
        assertNotEquals(hex(sealed.ciphertext), hex(again.ciphertext))
    }

    @Test
    fun wrongBindingsAndTamperAreRejected() {
        val sealed = seal()
        for (index in ids.indices) {
            val wrong = ids.toMutableList()
            wrong[index] = "55".repeat(16)
            assertFailsWith<Exception> { open(sealed.key, sealed.ciphertext, wrong) }
        }
        val wrongKey = sealed.key.copyOf()
        wrongKey[0] = (wrongKey[0].toInt() xor 1).toByte()
        assertFailsWith<Exception> { open(wrongKey, sealed.ciphertext) }
        for (index in listOf(1, 13, sealed.ciphertext.size - 1)) {
            val tampered = sealed.ciphertext.copyOf()
            tampered[index] = (tampered[index].toInt() xor 1).toByte()
            assertFailsWith<Exception> { open(sealed.key, tampered) }
        }
        val wrongVersion = sealed.ciphertext.copyOf()
        wrongVersion[0] = 2
        assertFailsWith<Exception> { open(sealed.key, wrongVersion) }
        assertFailsWith<Exception> { open(sealed.key, sealed.ciphertext.copyOf(sealed.ciphertext.size - 1)) }
        assertFailsWith<Exception> { open(sealed.key, sealed.ciphertext.copyOf(sealed.ciphertext.size + 1)) }
    }

    @Test
    fun malformedInputsAndBudgetsAreEnforced() {
        for (index in ids.indices) {
            for (invalid in listOf("", "00".repeat(16), "zz".repeat(16), "11".repeat(15))) {
                val bindings = ids.toMutableList()
                bindings[index] = invalid
                assertFailsWith<Exception> { seal(bindings = bindings) }
            }
        }
        val sealed = seal()
        for (length in listOf(0, 15, 17)) {
            assertFailsWith<Exception> { open(ByteArray(length), sealed.ciphertext) }
        }
        assertCiphertextSizeError { open(sealed.key, ByteArray(0)) }
        for (length in listOf(1, 28)) {
            assertCiphertextSizeError { open(sealed.key, sealed.ciphertext.copyOf(length)) }
        }
        assertFailsWith<Exception> { seal(ByteArray(0)) }
        assertFailsWith<Exception> { seal(ByteArray(maxPlaintext + 1)) }
        val oversized = ByteArray(10 * 1024 * 1024 + 1)
        sealed.ciphertext.copyInto(oversized)
        assertCiphertextSizeError { open(sealed.key, oversized) }

        val largest = ByteArray(maxPlaintext) { 0x61 }
        val maxSealed = seal(largest)
        assertEquals(10 * 1024 * 1024, maxSealed.ciphertext.size)
        val opened = open(maxSealed.key, maxSealed.ciphertext)
        assertEquals(largest.size, opened.size)
        assertEquals(largest[0], opened[0])
        assertEquals(largest[largest.size - 1], opened[opened.size - 1])
    }

    @Test
    fun errorsDoNotEchoSecrets() {
        val sealed = seal()
        val wrongKey = sealed.key.copyOf()
        wrongKey[0] = (wrongKey[0].toInt() xor 1).toByte()
        val error = assertFailsWith<Exception> { open(wrongKey, sealed.ciphertext) }
        val message = error.message.orEmpty()
        assertFalse(message.contains("synthetic attachment plaintext"))
        assertFalse(message.contains(hex(sealed.key)))
        assertFalse(message.contains(room))
    }
}
