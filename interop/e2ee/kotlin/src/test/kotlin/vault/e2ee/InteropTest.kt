package vault.e2ee

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import uniffi.vault_e2ee.decodeEnvelope
import uniffi.vault_e2ee.encodeEnvelope
import uniffi.vault_e2ee.envelopeAad
import uniffi.vault_e2ee.verifyCryptoBasics
import uniffi.vault_e2ee.verifyMessageProtection
import uniffi.vault_e2ee.verifySecretTree

class InteropTest {
    @Test
    fun officialCryptoBasicsVectors() {
        val input = File(System.getProperty("vault.e2ee.vectors")).readText()
        assertTrue(verifyCryptoBasics(input) > 0u)
    }

    @Test
    fun envelopeMatchesTheSharedContract() {
        val metadata = """{"version":1,"room_id":"00000000-0000-4000-8000-000000000001","group_id":"00000000000000000000000000000001","epoch":7,"sender_device_id":"00000000-0000-4000-8000-000000000002","client_message_id":"00000000-0000-4000-8000-000000000003","content_type":1,"private_message":"01020304"}"""
        val encoded = encodeEnvelope(metadata)
        assertEquals(metadata, decodeEnvelope(encoded, "00000000-0000-4000-8000-000000000001"))
        assertEquals(
            "0100000000000040008000000000000001000000000000000000000000000000010000000000000007000000000000400080000000000000020000000000004000800000000000000301",
            envelopeAad(encoded),
        )
        assertFailsWith<Exception> { decodeEnvelope(encoded + "00", null) }
        assertFailsWith<Exception> { decodeEnvelope("01" + "00".repeat(16) + encoded.substring(34), null) }
        assertFailsWith<Exception> { decodeEnvelope("02" + encoded.substring(2), null) }
        assertFailsWith<Exception> { decodeEnvelope(encoded, "00000000-0000-4000-8000-000000000004") }
    }

    @Test
    fun officialSecretTreeVectors() {
        val input = File(System.getProperty("vault.e2ee.secret.tree.vectors")).readText()
        assertTrue(verifySecretTree(input) > 0u)
    }

    @Test
    fun officialMessageProtectionApplicationVector() {
        val input = File(System.getProperty("vault.e2ee.message.protection.vectors")).readText()
        assertEquals(1u, verifyMessageProtection(input))
    }
}
