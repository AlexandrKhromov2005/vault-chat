package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.Gateway
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionStore
import io.github.alexandrkhromov2005.vaultchat.core.session.StoredSession
import java.net.InetAddress
import java.net.Proxy
import java.nio.file.Paths
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Dns
import okhttp3.OkHttpClient
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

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
)

/**
 * Opt-in companion of the actual Go synthetic PG fixture. The trusted parent
 * supplies a fresh owned local root and run UUID (not server/challenge data).
 * Only proves native public-key proposal, fixture-pinned provisioning and
 * actual Android SessionManager HTTPS refresh, not MLS KeyPackage/ACK yet.
 */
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

    @Test fun actualFixturePublicProposalAndBothHttpsRefreshFamilies() = runBlocking {
        assumeTrue("explicit cross-process synthetic fixture required", System.getenv("VAULT_NATIVE_PAIR_RENDEZVOUS_REQUIRED") == "1")
        val run = requireNotNull(System.getenv("VAULT_NATIVE_PAIR_RUN"))
        require(DeviceIdentityCrypto.isCanonicalUuid(run))
        val root = Paths.get(requireNotNull(System.getenv("VAULT_NATIVE_PAIR_ROOT")))
        val files = NativeRendezvousFiles(root)
        val ownerSeed = DeviceIdentityCrypto.generateSeed()
        val recipientSeed = DeviceIdentityCrypto.generateSeed()
        val proposal = try { NativePublicProvisionCodec.proposal(run, ownerSeed, recipientSeed) }
            finally { ownerSeed.fill(0); recipientSeed.fill(0) }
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
            suspend fun refresh(user: String, credential: String) {
                val manager = SessionManager(Mem(StoredSession(address.toString(), user, "synthetic", credential)), gateway,
                    false, System::currentTimeMillis, { System.nanoTime() / 1_000_000L })
                manager.restore()
                val session = manager.state.value as SessionState.SignedIn
                assertEquals(user, session.userId)
                assertEquals(address, session.server)
                // Credentials remain private; assertion never shows token text.
                assertTrue(manager.accessToken().isNotBlank())
                assertSame(session, manager.state.value)
            }
            refresh(control.ownerUser, control.ownerRefresh)
            refresh(control.recipientUser, control.recipientRefresh)
            files.writeSignal(NativeRendezvousFiles.SignalStage.DONE,
                Json.encodeToString(NativeCrossProcessDone.serializer(), NativeCrossProcessDone(1, run, ready.provisionSHA)).encodeToByteArray())
        } finally {
            client.connectionPool.evictAll()
            client.dispatcher.executorService.shutdown()
        }
    }
}
