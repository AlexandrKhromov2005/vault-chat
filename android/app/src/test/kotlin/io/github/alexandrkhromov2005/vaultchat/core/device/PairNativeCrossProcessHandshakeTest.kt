package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.Gateway
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionStore
import io.github.alexandrkhromov2005.vaultchat.core.session.StoredSession
import java.io.File
import java.net.InetAddress
import java.net.Proxy
import java.nio.file.Files
import java.nio.file.Paths
import java.security.SecureRandom
import java.util.Base64
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Dns
import okhttp3.OkHttpClient
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode

@Serializable
private class NativeCrossProcessReady(
    val version: Int,
    val run: String,
    @SerialName("proposal_sha256") val proposalSHA: String,
    @SerialName("provision_sha256") val provisionSHA: String,
    @SerialName("control_sha256") val controlSHA: String,
) { override fun toString() = "[synthetic fixture ready]" }

@Serializable
private data class NativeCrossProcessDone(
    val version: Int,
    val run: String,
    @SerialName("provision_sha256") val provisionSHA: String,
    @SerialName("recipient_ref") val recipientRef: String,
    @SerialName("recipient_digest") val recipientDigest: String,
    @SerialName("not_before") val notBefore: String,
    @SerialName("not_after") val notAfter: String,
)

/**
 * Opt-in companion of the actual Go synthetic PG fixture. The trusted parent
 * supplies a fresh owned local root and run UUID (not server/challenge data).
 * Only proves native public-key proposal, fixture-pinned provisioning and
 * actual Android SessionManager HTTPS refresh and recipient native KeyPackage
 * publication through the existing authenticated API. No TAKE, Welcome or ACK.
 */
@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairNativeCrossProcessHandshakeTest {
    private class Mem(private var value: StoredSession?) : SessionStore {
        override suspend fun load() = value
        override suspend fun save(session: StoredSession) { value = session }
        override suspend fun clear() { value = null }
    }

    private fun fixtureClient(ca: X509Certificate): OkHttpClient {
        val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null); setCertificateEntry("fixture", ca) }
        val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
        val manager = managers.trustManagers.single() as X509TrustManager
        val tls = SSLContext.getInstance("TLS").apply { init(null, arrayOf(manager), null) }
        return OkHttpClient.Builder().sslSocketFactory(tls.socketFactory, manager)
            .proxy(Proxy.NO_PROXY).dns(Dns { host ->
                check(host == "127.0.0.1") { "nonfixture host" }
                listOf(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
            }).followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
            .callTimeout(10, TimeUnit.SECONDS).build()
    }

    private suspend fun publishRecipientPackage(
        root: File,
        provision: NativePublicProvision,
        sessions: SessionManager,
        seed: ByteArray,
        provisionSHA: String,
    ): NativeCrossProcessDone {
        val session = sessions.state.value as SessionState.SignedIn
        val api = SessionTrustApi(sessions, session)
        val checkSession = { api.assertCurrentSession(session) }
        val account = provision.recipientUser
        val deviceId = provision.recipientDevice
        val server = provision.origin
        val expectedKey = provision.recipientKey.hexToByteArray()
        require(session.userId == account && session.server.toString() == server)
        require(DeviceIdentityCrypto.derivePublicKey(seed).contentEquals(expectedKey))
        val remote = sessions.authorized(session) { device(it, deviceId) }.body
        val trustVersion = sessions.authorized(session) { deviceTrust(it, account) }.body
        require(remote.deviceId == deviceId && remote.publicKey == Base64.getEncoder().encodeToString(expectedKey) && remote.algorithm == "ed25519" && remote.revokedAt == null)
        require(trustVersion.userId == account && trustVersion.version == provision.recipientTrust.toLong() && provision.recipientTrust == 1)
        checkSession()
        val identityCipher = SyntheticJceCipher()
        val trustCipher = SyntheticJceCipher()
        val wrappingCipher = SyntheticJceCipher()
        val clients = Files.createTempDirectory(root.toPath(), "recipient-client-").toFile()
        try {
            val identity = EncryptedFileDeviceIdentityStore(
                File(clients, "identity"), server, account, identityCipher,
                random = object : SecureRandom() {
                    override fun nextBytes(bytes: ByteArray) {
                        require(bytes.size == seed.size)
                        seed.copyInto(bytes)
                    }
                },
                newDeviceId = { deviceId },
            )
            val local = identity.create()
            seed.fill(0)
            require(local.deviceId == deviceId && local.publicKey.contentEquals(expectedKey))
            val registered = identity.markRegistered(deviceId, expectedKey, remote.enrolledAt)
            require(registered.state == DeviceIdentityState.REGISTERED)
            val trust = DeviceTrustManager(
                TrustStore(File(clients, "trust"), server, account, account, trustCipher, checkSession),
                api, NativeTrust, IdentityTrustSigner(identity), server, account,
            )
            // Explicit synthetic provision bootstrap, not a verified remote trust
            // list. Go fixtures currently store opaque trust-list bytes; the actual
            // Auth GET above checks version, and device GET checks registered key.
            trust.bootstrap(session, """{"user_id":"$account","version":1,"entries":[{"device_id":"$deviceId","public_key":"${provision.recipientKey}","revoked":false}],"challenge_tombstones":[]}""")
            val scope = KeyPackageJournalStorage.scopeId(server, account, deviceId)
            fun journal(id: String): KeyPackageJournal {
                require(id == deviceId)
                return KeyPackageJournal(File(clients, "journal"), scope, checkSession, Dispatchers.IO)
            }
            val issue = KeyPackageIssuanceManager(server, account, account, session, identity, trust, ::journal,
                { id, db -> require(id == deviceId); KeyPackageWrappingKeyStore(File(clients, "wrapping"), scope, db, wrappingCipher, checkSession) }, checkSession)
            val issued = issue.issue()
            try {
                // Reopen the actual scoped SQLite journal (same test-owned cipher
                // lifetime); the pending public wire must match what native issued.
                val reopened = journal(deviceId).readPendingWire(issued.ref, 1) ?: error("missing native pending wire")
                try { require(reopened.contentEquals(issued.wire)) } finally { reopened.fill(0) }
                val metadata = Json.parseToJsonElement(trust.keyPackageMetadata(session, deviceId, issued.wire.toHexString())).jsonObject
                fun field(name: String) = metadata.getValue(name).jsonPrimitive.content
                require(field("ref") == issued.ref && field("trust_version") == "1" && field("last_resort") == "false")
                val digest = DeviceIdentityCrypto.sha256Hex(issued.wire)
                try {
                    trust.keyPackageMetadata(session, provision.ownerDevice, issued.wire.toHexString())
                    fail("native package must not validate as the other device")
                } catch (_: DeviceTrustException) {
                    // The same native wire is not a package for the other device.
                }
                val publish = KeyPackagePublicationManager(server, account, account, session, sessions, identity, trust, ::journal, checkSession)
                publish.publishPending(issued.ref)
                checkSession()
                return NativeCrossProcessDone(2, provision.run, provisionSHA, issued.ref, digest, field("not_before"), field("not_after"))
            } finally { issued.wire.fill(0) }
        } finally {
            // Synthetic test ciphers retain instrumentation copies; wipe them,
            // never export a seed or wrapping key, remove only owned fixture data.
            for (cipher in listOf(identityCipher, trustCipher, wrappingCipher)) {
                cipher.encryptInputSnapshots.forEach { it.fill(0) }
                cipher.lastEncryptInput?.fill(0)
                cipher.lastDecryptOutput?.fill(0)
                cipher.destroyKey()
            }
            clients.deleteRecursively()
        }
    }

    @Test fun actualFixturePublicProposalAndBothHttpsRefreshFamilies() = runBlocking {
        assumeTrue("explicit cross-process synthetic fixture required", System.getenv("VAULT_NATIVE_PAIR_RENDEZVOUS_REQUIRED") == "1")
        val run = requireNotNull(System.getenv("VAULT_NATIVE_PAIR_RUN"))
        require(DeviceIdentityCrypto.isCanonicalUuid(run))
        val root = Paths.get(requireNotNull(System.getenv("VAULT_NATIVE_PAIR_ROOT")))
        val files = NativeRendezvousFiles(root)
        val ownerSeed = DeviceIdentityCrypto.generateSeed()
        val recipientSeed = DeviceIdentityCrypto.generateSeed()
        try {
            val proposal = try { NativePublicProvisionCodec.proposal(run, ownerSeed, recipientSeed) }
                finally { ownerSeed.fill(0) }
            files.writePublic(NativeRendezvousFiles.PublicStage.PROPOSAL, proposal)
            withTimeout(60_000) {
                while (!files.signalPresent(NativeRendezvousFiles.SignalStage.READY)) delay(20)
            }
            val readyRaw = files.readSignal(NativeRendezvousFiles.SignalStage.READY)
            val ready = try { Json.decodeFromString(NativeCrossProcessReady.serializer(), readyRaw.decodeToString(throwOnInvalidSequence = true)) }
                catch (_: IllegalArgumentException) { error("invalid fixture ready signal") }
                catch (_: java.nio.charset.CharacterCodingException) { error("invalid fixture ready signal") }
            val canonical = Json.encodeToString(NativeCrossProcessReady.serializer(), ready).encodeToByteArray()
            require(canonical.contentEquals(readyRaw) && ready.version == 1 && ready.run == run && ready.proposalSHA == DeviceIdentityCrypto.sha256Hex(proposal))
            PairDeliveryManifest.digest(ready.provisionSHA)
            PairDeliveryManifest.digest(ready.controlSHA)
            val provisionRaw = files.readPublic(NativeRendezvousFiles.PublicStage.PROVISION)
            val (provision, ca) = NativePublicProvisionCodec.decode(provisionRaw, ready.provisionSHA, proposal, run)
            val controlRaw = files.takePrivate()
            val control = try { NativePrivateControlCodec.decode(controlRaw, ready.controlSHA, provisionRaw, ready.provisionSHA, provision) }
                finally { controlRaw.fill(0) }
            val address = ServerAddress.parse(provision.origin, false)
            val client = fixtureClient(ca)
            try {
                val gateway = Gateway(client)
                suspend fun refresh(user: String, credential: String): SessionManager {
                    val manager = SessionManager(Mem(StoredSession(address.toString(), user, "synthetic", credential)), gateway,
                        false, System::currentTimeMillis, { System.nanoTime() / 1_000_000L })
                    manager.restore()
                    val session = manager.state.value as SessionState.SignedIn
                    assertEquals(user, session.userId)
                    assertEquals(address, session.server)
                    // Credentials remain private; assertion never shows token text.
                    assertTrue(manager.accessToken().isNotBlank())
                    assertSame(session, manager.state.value)
                    return manager
                }
                refresh(control.ownerUser, control.ownerRefresh)
                val recipient = refresh(control.recipientUser, control.recipientRefresh)
                val done = publishRecipientPackage(root.toFile(), provision, recipient, recipientSeed, ready.provisionSHA)
                files.writeSignal(NativeRendezvousFiles.SignalStage.DONE,
                    Json.encodeToString(NativeCrossProcessDone.serializer(), done).encodeToByteArray())
            } finally {
                client.connectionPool.evictAll()
                client.dispatcher.executorService.shutdown()
            }
        } finally { recipientSeed.fill(0) }
    }
}
