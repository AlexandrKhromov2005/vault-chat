package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.TimeUnit
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Test-only public handshake. Never carries a seed, credential, or real user data. */
@Serializable
internal data class NativePublicProposal(
    val version: Int,
    val run: String,
    @SerialName("owner_key") val ownerKey: String,
    @SerialName("recipient_key") val recipientKey: String,
)

@Serializable
internal data class NativePublicProvision(
    val version: Int,
    val run: String,
    @SerialName("proposal_sha256") val proposalSha256: String,
    val origin: String,
    @SerialName("ca_der") val caDer: String,
    val deployment: String,
    val room: String,
    val group: String,
    @SerialName("owner_user") val ownerUser: String,
    @SerialName("owner_device") val ownerDevice: String,
    @SerialName("recipient_user") val recipientUser: String,
    @SerialName("recipient_device") val recipientDevice: String,
    @SerialName("owner_key") val ownerKey: String,
    @SerialName("recipient_key") val recipientKey: String,
    @SerialName("owner_trust") val ownerTrust: Int,
    @SerialName("recipient_trust") val recipientTrust: Int,
)

/** No file/transport or production call site. Expected digest comes only from the trusted fixture parent. */
internal object NativePublicProvisionCodec {
    private val canonical = Json { ignoreUnknownKeys = false; encodeDefaults = true }
    private fun uuid(value: String) = require(DeviceIdentityCrypto.isCanonicalUuid(value))

    fun proposal(run: String, ownerSeed: ByteArray, recipientSeed: ByteArray): ByteArray {
        uuid(run)
        // The seeds stay inside the native fixture. Only their public keys cross.
        val owner = DeviceIdentityCrypto.derivePublicKey(ownerSeed).toHexString()
        val recipient = DeviceIdentityCrypto.derivePublicKey(recipientSeed).toHexString()
        require(owner != recipient)
        return canonical.encodeToString(NativePublicProposal.serializer(), NativePublicProposal(1, run, owner, recipient)).encodeToByteArray()
    }

    fun decode(raw: ByteArray, expectedSha256: String, expectedProposal: ByteArray, expectedRun: String): Pair<NativePublicProvision, X509Certificate> {
        require(raw.size in 1..8192 && expectedProposal.size in 1..512)
        uuid(expectedRun)
        require(DeviceIdentityCrypto.sha256Hex(raw) == expectedSha256)
        val proposal = canonical.decodeFromString(NativePublicProposal.serializer(), expectedProposal.decodeToString(throwOnInvalidSequence = true))
        require(canonical.encodeToString(NativePublicProposal.serializer(), proposal).encodeToByteArray().contentEquals(expectedProposal))
        require(proposal.version == 1 && proposal.run == expectedRun && proposal.ownerKey != proposal.recipientKey)
        PairDeliveryManifest.digest(proposal.ownerKey)
        PairDeliveryManifest.digest(proposal.recipientKey)
        val p = canonical.decodeFromString(NativePublicProvision.serializer(), raw.decodeToString(throwOnInvalidSequence = true))
        // Exact roundtrip denies duplicate, unknown, reordered or aliased fields;
        // JSON contains only canonical ASCII public identifiers/base64.
        require(canonical.encodeToString(NativePublicProvision.serializer(), p).encodeToByteArray().contentEquals(raw))
        require(p.version == 1 && p.run == expectedRun && p.proposalSha256 == DeviceIdentityCrypto.sha256Hex(expectedProposal))
        require(p.ownerKey == proposal.ownerKey && p.recipientKey == proposal.recipientKey)
        listOf(p.deployment, p.room, p.group, p.ownerUser, p.ownerDevice, p.recipientUser, p.recipientDevice).forEach(::uuid)
        require(p.ownerUser != p.recipientUser && p.ownerDevice != p.recipientDevice && p.ownerTrust == 1 && p.recipientTrust == 1)
        val addr = ServerAddress.parse(p.origin, false)
        require(addr.toString() == p.origin && addr.url.isHttps && addr.url.host == "127.0.0.1" && addr.url.port in 1..65535)
        val der = Base64.getDecoder().decode(p.caDer)
        require(der.size in 1..4096 && Base64.getEncoder().encodeToString(der) == p.caDer)
        val ca = ByteArrayInputStream(der).use { input ->
            (CertificateFactory.getInstance("X.509").generateCertificate(input) as X509Certificate).also {
                require(input.available() == 0 && it.encoded.contentEquals(der))
            }
        }
        require(ca.basicConstraints >= 0 && ca.keyUsage?.getOrNull(5) == true)
        ca.checkValidity()
        ca.verify(ca.publicKey)
        // Return only an exact fixture-local trust root; future TLS still uses
        // normal hostname verification and a trust store containing only this CA.
        return p to ca
    }
}

class PairNativePublicProvisionContractTest {
    @get:Rule val folder = TemporaryFolder()
    private val run = "00000000-0000-4000-8000-0000000000a1"
    private val ownerKey = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
    private val recipientKey = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"
    private val golden = """{"version":1,"run":"$run","owner_key":"$ownerKey","recipient_key":"$recipientKey"}"""

    @Test fun independentlyDerivedPublicProposalMatchesGoCanonicalWire() {
        val ownerSeed = ByteArray(32) { 1 }
        val recipientSeed = ByteArray(32) { 2 }
        try {
            assertEquals(golden, NativePublicProvisionCodec.proposal(run, ownerSeed, recipientSeed).decodeToString())
        } finally {
            ownerSeed.fill(0)
            recipientSeed.fill(0)
        }
    }

    /** Local test CA only. No network or real identity is involved. */
    private fun fixtureCA(): String {
        val file = File(folder.newFolder(), "fixture.p12")
        val password = "synthetic-test-only".toCharArray()
        val keytool = File(System.getProperty("java.home"), "bin/keytool")
        val process = ProcessBuilder(keytool.absolutePath, "-genkeypair", "-alias", "fixture", "-keyalg", "EC",
            "-groupname", "secp256r1", "-storetype", "PKCS12", "-keystore", file.absolutePath,
            "-storepass", String(password), "-keypass", String(password), "-dname", "CN=fixture",
            "-ext", "bc=ca:true", "-ext", "ku=keyCertSign", "-validity", "2", "-noprompt")
            .redirectErrorStream(true).redirectOutput(File(file.parentFile, "keytool.log")).start()
        try {
            assertTrue(process.waitFor(15, TimeUnit.SECONDS))
            assertEquals(0, process.exitValue())
            val keyStore = KeyStore.getInstance("PKCS12").apply { file.inputStream().use { load(it, password) } }
            return Base64.getEncoder().encodeToString(keyStore.getCertificate("fixture").encoded)
        } finally {
            if (process.isAlive) process.destroyForcibly()
            password.fill('\u0000')
        }
    }

    @Test fun pinnedProvisionRejectsWrongRunKeysOriginAndUntrustedBytes() {
        val proposal = golden.encodeToByteArray()
        val p = NativePublicProvision(1, run, DeviceIdentityCrypto.sha256Hex(proposal), "https://127.0.0.1:12345", fixtureCA(),
            "00000000-0000-4000-8000-0000000000d1", "00000000-0000-4000-8000-0000000000a2", "00000000-0000-4000-8000-0000000000b1",
            "00000000-0000-4000-8000-0000000000c1", "00000000-0000-4000-8000-0000000000c2",
            "00000000-0000-4000-8000-0000000000e1", "00000000-0000-4000-8000-0000000000e2", ownerKey, recipientKey, 1, 1)
        fun encode(value: NativePublicProvision) = Json.encodeToString(NativePublicProvision.serializer(), value).encodeToByteArray()
        val raw = encode(p)
        val pin = DeviceIdentityCrypto.sha256Hex(raw)
        assertEquals(p, NativePublicProvisionCodec.decode(raw, pin, proposal, run).first)
        val changes = listOf(p.copy(run = p.room), p.copy(ownerKey = recipientKey), p.copy(recipientUser = p.ownerUser),
            p.copy(origin = "https://localhost:12345"), p.copy(origin = "http://127.0.0.1:12345"),
            p.copy(origin = "https://127.0.0.1:12345/path"), p.copy(ownerTrust = 2), p.copy(caDer = "AAAA"))
        for (bad in changes) {
            val b = encode(bad)
            assertTrue(runCatching { NativePublicProvisionCodec.decode(b, DeviceIdentityCrypto.sha256Hex(b), proposal, run) }.isFailure)
        }
        val duplicate = raw.decodeToString().replace("\"version\":1", "\"version\":1,\"version\":1").encodeToByteArray()
        assertTrue(runCatching { NativePublicProvisionCodec.decode(duplicate, DeviceIdentityCrypto.sha256Hex(duplicate), proposal, run) }.isFailure)
        assertTrue(runCatching { NativePublicProvisionCodec.decode(raw, "00".repeat(32), proposal, run) }.isFailure)
    }
}
