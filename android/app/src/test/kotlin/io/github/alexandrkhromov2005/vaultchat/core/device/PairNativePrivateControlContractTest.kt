package io.github.alexandrkhromov2005.vaultchat.core.device

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test

/** Dedicated synthetic fixture control only. Never log the credential-bearing object. */
@Serializable
internal class NativePrivateControl(
    val version: Int,
    val run: String,
    @SerialName("provision_sha256") val provisionSha256: String,
    val origin: String,
    val deployment: String,
    @SerialName("owner_user") val ownerUser: String,
    @SerialName("owner_device") val ownerDevice: String,
    @SerialName("owner_family") val ownerFamily: String,
    @SerialName("owner_refresh") val ownerRefresh: String,
    @SerialName("recipient_user") val recipientUser: String,
    @SerialName("recipient_device") val recipientDevice: String,
    @SerialName("recipient_family") val recipientFamily: String,
    @SerialName("recipient_refresh") val recipientRefresh: String,
) {
    override fun toString() = "[private synthetic control]"
}

/** No file/pipe transport yet. Only a trusted parent can supply the two exact pins. */
internal object NativePrivateControlCodec {
    private val canonical = Json { ignoreUnknownKeys = false; encodeDefaults = true }
    private fun token(value: String) = value.length in 1..2048 && value.all { it.code in 0x21..0x7e }
    private fun reject(): Nothing = throw IllegalArgumentException("invalid private synthetic control")

    fun decode(raw: ByteArray, expectedControlSha: String, provisionRaw: ByteArray, expectedProvisionSha: String,
        verifiedProvision: NativePublicProvision): NativePrivateControl {
        if (raw.size !in 1..8192 || provisionRaw.size !in 1..8192 ||
            DeviceIdentityCrypto.sha256Hex(raw) != expectedControlSha ||
            DeviceIdentityCrypto.sha256Hex(provisionRaw) != expectedProvisionSha ||
            !canonical.encodeToString(NativePublicProvision.serializer(), verifiedProvision).encodeToByteArray().contentEquals(provisionRaw)
        ) reject()
        // Never propagate parser messages containing fragments of a credential.
        val control = try {
            canonical.decodeFromString(NativePrivateControl.serializer(), raw.decodeToString(throwOnInvalidSequence = true))
        } catch (_: IllegalArgumentException) { reject() }
        catch (_: java.nio.charset.CharacterCodingException) { reject() }
        val encoded = canonical.encodeToString(NativePrivateControl.serializer(), control).encodeToByteArray()
        try { if (!encoded.contentEquals(raw)) reject() } finally { encoded.fill(0) }
        if (control.version != 1 || control.run != verifiedProvision.run || control.provisionSha256 != expectedProvisionSha ||
            control.origin != verifiedProvision.origin || control.deployment != verifiedProvision.deployment ||
            control.ownerUser != verifiedProvision.ownerUser || control.ownerDevice != verifiedProvision.ownerDevice ||
            control.recipientUser != verifiedProvision.recipientUser || control.recipientDevice != verifiedProvision.recipientDevice ||
            !DeviceIdentityCrypto.isCanonicalUuid(control.ownerFamily) || !DeviceIdentityCrypto.isCanonicalUuid(control.recipientFamily) ||
            control.ownerFamily == control.recipientFamily || !token(control.ownerRefresh) || !token(control.recipientRefresh) ||
            control.ownerRefresh == control.recipientRefresh
        ) reject()
        return control
    }
}

class PairNativePrivateControlContractTest {
    private fun id(suffix: String) = "00000000-0000-4000-8000-0000000000$suffix"
    @Test fun exactPrivateControlBindingAndNoCredentialInPublicDescriptor() {
        val p = NativePublicProvision(1, id("a1"), "11".repeat(32), "https://127.0.0.1:12345", "fixture-public-CA",
            id("d1"), id("a2"), id("b1"), id("c1"), id("c2"), id("e1"), id("e2"), "22".repeat(32), "33".repeat(32), 1, 1)
        // This is a pure control-envelope test. The actual verified CA descriptor
        // is the separately tested public codec; no TLS authority is claimed here.
        val provision = Json.encodeToString(NativePublicProvision.serializer(), p).encodeToByteArray()
        val digest = DeviceIdentityCrypto.sha256Hex(provision)
        val ownerToken = "synthetic-owner-only"
        val recipientToken = "synthetic-recipient-only"
        val good = NativePrivateControl(1, p.run, digest, p.origin, p.deployment, p.ownerUser, p.ownerDevice, id("f1"), ownerToken,
            p.recipientUser, p.recipientDevice, id("f2"), recipientToken)
        val raw = Json.encodeToString(NativePrivateControl.serializer(), good).encodeToByteArray()
        try {
            fun decode(b: ByteArray) = NativePrivateControlCodec.decode(b, DeviceIdentityCrypto.sha256Hex(b), provision, digest, p)
            val result = decode(raw)
            assertTrue(result.ownerRefresh == ownerToken && result.recipientRefresh == recipientToken)
            assertEquals("[private synthetic control]", result.toString())
            assertFalse(provision.decodeToString().contains(ownerToken))
            assertFalse(provision.decodeToString().contains(recipientToken))
            val text = raw.decodeToString()
            val bad = listOf(
                text.replace(p.run, p.room), text.replace(digest, "44".repeat(32)), text.replace(p.deployment, p.group),
                text.replace(p.origin, "https://localhost:12345"), text.replace(p.ownerDevice, p.recipientDevice),
                text.replace(id("f2"), id("f1")), text.replace(recipientToken, ownerToken), text.replace(recipientToken, "x".repeat(2049)),
                text.replace("\"version\":1", "\"version\":1,\"version\":1"), text + "{}",
            )
            for (s in bad) {
                val bytes = s.encodeToByteArray()
                try { assertTrue(runCatching { decode(bytes) }.isFailure) } finally { bytes.fill(0) }
            }
            assertTrue(runCatching { NativePrivateControlCodec.decode(raw, "00".repeat(32), provision, digest, p) }.isFailure)
        } finally { raw.fill(0) }
    }
}
