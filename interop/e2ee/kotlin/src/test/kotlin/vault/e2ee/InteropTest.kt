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
        val fixture = File(
            File(System.getProperty("vault.e2ee.vectors")).parentFile,
            "envelope-v1.json",
        ).readText()
        fun stringField(name: String): String =
            Regex("\"$name\"\\s*:\\s*\"([^\"]+)\"").find(fixture)!!.groupValues[1]
        fun numberField(name: String): String =
            Regex("\"$name\"\\s*:\\s*(\\d+)").find(fixture)!!.groupValues[1]

        val roomId = stringField("room_id")
        val privateMessage = stringField("private_message")
        val metadata = """{"version":${numberField("version")},"room_id":"$roomId","group_id":"${stringField("group_id")}","epoch":${numberField("epoch")},"sender_device_id":"${stringField("sender_device_id")}","client_message_id":"${stringField("client_message_id")}","content_type":${numberField("content_type")},"private_message":"$privateMessage"}"""
        val encoded = stringField("envelope_hex")
        val aad = stringField("aad_hex")
        assertEquals(encoded, encodeEnvelope(metadata))
        assertEquals(metadata, decodeEnvelope(encoded, roomId))
        assertEquals(aad, envelopeAad(encoded))

        // The previous QUIC variable-length VLBytes form is not a fallback.
        val previousVariableLength =
            aad + "%02x".format(privateMessage.length / 2) + privateMessage
        assertFailsWith<Exception> { decodeEnvelope(previousVariableLength, null) }
        assertFailsWith<Exception> { envelopeAad(previousVariableLength) }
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
