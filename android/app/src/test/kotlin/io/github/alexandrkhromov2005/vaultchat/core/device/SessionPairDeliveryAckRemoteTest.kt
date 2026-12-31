package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.Gateway
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionStore
import io.github.alexandrkhromov2005.vaultchat.core.session.StoredSession
import kotlinx.coroutines.runBlocking
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import okhttp3.Dns
import okhttp3.OkHttpClient
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File
import java.net.InetAddress
import java.net.Proxy
import java.security.KeyStore
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Collections
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

@RunWith(RobolectricTestRunner::class)
class SessionPairDeliveryAckRemoteTest {
    @get:Rule val folder = TemporaryFolder()
    private val user = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val owner = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val deployment = "00000000-0000-4000-8000-0000000000d1"
    private val family = "00000000-0000-4000-8000-0000000000f1"
    private val room = "00000000-0000-4000-8000-0000000000a1"
    private val fields = PairDeliveryAckFields(room, "00000000-0000-4000-8000-0000000000b1", owner, user,
        1, 1, "11".repeat(32), "22".repeat(32), "33".repeat(32))
    private val submission = PairDeliveryAckSubmission(fields, "44".repeat(32), "55".repeat(64), "66".repeat(64))
    private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private fun b64(value: String) = Base64.getEncoder().encodeToString(value.hexToByteArray())
    private val challengePath = "/pair-delivery/ack/challenge"
    private val ackPath = "/pair-delivery/ack"
    private val refreshPath = "/api/v1/auth/refresh"

    private class Mem(var stored: StoredSession?) : SessionStore {
        override suspend fun load() = stored
        override suspend fun save(session: StoredSession) { stored = session }
        override suspend fun clear() { stored = null }
    }

    /** Test-only fresh localhost certificate; no shared TLS trust or private key. */
    private fun tls(server: MockWebServer): OkHttpClient {
        val file = File(folder.newFolder(), "fixture.p12")
        val password = "synthetic-test-only".toCharArray()
        val keytool = File(System.getProperty("java.home"), "bin/keytool")
        val process = ProcessBuilder(keytool.absolutePath, "-genkeypair", "-alias", "fixture",
            "-keyalg", "EC", "-groupname", "secp256r1", "-storetype", "PKCS12", "-keystore", file.absolutePath,
            "-storepass", String(password), "-keypass", String(password), "-dname", "CN=localhost",
            "-ext", "SAN=dns:localhost", "-validity", "2", "-noprompt")
            .redirectErrorStream(true).redirectOutput(File(file.parentFile, "keytool.log")).start()
        try {
            assertTrue("fixture keytool timeout", process.waitFor(15, TimeUnit.SECONDS))
            assertEquals(0, process.exitValue())
            val keyStore = KeyStore.getInstance("PKCS12").apply { file.inputStream().use { load(it, password) } }
            val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keyStore, password) }
            val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setCertificateEntry("fixture", keyStore.getCertificate("fixture"))
            }
            val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
            val trustManager = managers.trustManagers.single() as X509TrustManager
            server.useHttps(SSLContext.getInstance("TLS").apply { init(keyManagers.keyManagers, null, null) }.socketFactory)
            val client = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trustManager), null) }
            return OkHttpClient.Builder().sslSocketFactory(client.socketFactory, trustManager)
                .proxy(Proxy.NO_PROXY).dns(Dns { host ->
                    check(host == "localhost" || host == "127.0.0.1") { "non-fixture DNS" }
                    listOf(loopback)
                }).callTimeout(5, TimeUnit.SECONDS).build()
        } finally {
            if (process.isAlive) process.destroyForcibly()
            password.fill('\u0000')
        }
    }

    private inner class Fixture(val server: MockWebServer) {
        private val http = tls(server)
        private val gateway = Gateway(http)
        @Volatile var now = Instant.parse("2026-10-27T12:00:00Z")
        var elapsed = 1_000_000L
        @Volatile var refreshes = 0
        @Volatile var responseCode = 200
        @Volatile var challengeDeployment = deployment
        @Volatile var challengeFamily = family
        val events: MutableList<String> = Collections.synchronizedList(mutableListOf())
        val address: ServerAddress
        init {
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val path = request.url.encodedPath
                    events += "$path ${request.headers["Authorization"].orEmpty()}"
                    return when(path) {
                        refreshPath -> {
                            val n = ++refreshes
                            reply(200, """{"user_id":"$user","token_type":"Bearer","access_token":"access-$n","refresh_token":"refresh-$n","access_expires_at":"${now.plusSeconds(900)}","refresh_expires_at":"${now.plusSeconds(86400)}"}""")
                        }
                        challengePath -> reply(200, """{"challenge":{"deployment":"$challengeDeployment","family":"$challengeFamily","room_id":"$room","owner_user_id":"$owner","recipient_user_id":"$user","intent_digest":"${b64("77".repeat(32))}","nonce":"${b64(submission.nonce)}","expires_at_unix_micros":"1700000060000000"}}""")
                        ackPath -> if (responseCode == 307) MockResponse.Builder().code(307).addHeader("Location", "https://localhost:${server.port}/forbidden-redirect").build()
                        else if (responseCode != 200) reply(responseCode,"""{"error":{"code":"unauthenticated","message":"synthetic response"}}""")
                        else reply(200, """{"receipt":{"binding":"${b64(fields.binding)}","manifest":"${b64(fields.manifestDigest)}","ack_digest":"${b64("88".repeat(32))}","recipient_signature":"${b64(submission.recipientSignature)}","acknowledged_at_unix_micros":"1700000000000000","expires_at_unix_micros":"1700000060000000"}}""")
                        else -> reply(404, "{}")
                    }
                }
            }
            server.start(loopback, 0)
            address = ServerAddress.parse("https://localhost:${server.port}", false)
        }
        private fun reply(code: Int, json: String) = MockResponse.Builder().code(code)
            .addHeader("Date", DateTimeFormatter.RFC_1123_DATE_TIME.format(now.atOffset(ZoneOffset.UTC)))
            .addHeader("Content-Type", "application/json").body(json).build()
        suspend fun manager(origin: ServerAddress = address): Pair<SessionManager, SessionState.SignedIn> {
            val store = Mem(StoredSession(origin.toString(), user, "recipient", "refresh-0"))
            val manager = SessionManager(store, gateway, false, { now.toEpochMilli() }, { elapsed })
            manager.restore()
            return manager to (manager.state.value as SessionState.SignedIn)
        }
        fun advance(ms: Long) { now = now.plusMillis(ms); elapsed += ms }
    }

    @Test fun httpsRefreshBeforeGateAndNoRepeatOrRedirect() = runBlocking {
        MockWebServer().use { server ->
            val f = Fixture(server)
            val (m, session) = f.manager()
            val remote = SessionPairDeliveryAckRemote(m, session, f.address, deployment, family)
            val challenge = remote.issueChallengeOnce(session, fields)
            assertEquals(deployment, challenge.deploymentId)
            assertEquals(family, challenge.familyId)
            assertEquals(listOf("$refreshPath ", "$challengePath Bearer access-1"), f.events.toList())
            f.advance(850_000)
            val receipt = remote.submitOnce(session, submission) {
                assertEquals(2, f.refreshes)
                assertEquals("$refreshPath ", f.events.last())
                f.events += "gate"
            }
            assertEquals(fields.binding, receipt.binding)
            assertEquals(listOf("$refreshPath ", "$challengePath Bearer access-1", "$refreshPath ", "gate", "$ackPath Bearer access-2"), f.events.toList())
            val count = server.requestCount
            try { remote.submitOnce(session, submission) { throw TrustedPairJoinException() }; fail("send gate ignored") }
            catch (_: TrustedPairJoinException) { }
            assertEquals(count, server.requestCount)
            for (status in listOf(401, 307)) {
                f.responseCode = status
                val before = server.requestCount
                try { remote.submitOnce(session, submission) {}; fail("unexpected successful response") }
                catch (e: ApiException) { assertEquals(status, e.status) }
                assertEquals(before + 1, server.requestCount)
                assertEquals(2, f.refreshes)
                assertEquals("$ackPath Bearer access-2", f.events.last())
            }
        }
    }

    @Test fun independentlyPinnedFamilyRejectsForeignChallengeBeforeAnyAck() = runBlocking {
        MockWebServer().use { server ->
            val f = Fixture(server)
            val (m, session) = f.manager()
            val before = server.requestCount
            for (invalid in listOf("", "00000000-0000-0000-0000-000000000000", family.uppercase())) {
                assertThrows(IllegalArgumentException::class.java) {
                    SessionPairDeliveryAckRemote(m, session, f.address, deployment, invalid)
                }
            }
            assertEquals(before, server.requestCount)
            val remote = SessionPairDeliveryAckRemote(m, session, f.address, deployment, family)
            f.challengeFamily = fields.groupId
            try { remote.issueChallengeOnce(session, fields); fail("foreign authenticated family challenge accepted") }
            catch (_: TrustedPairJoinException) { }
            // Restored sessions have no access token; the first authorizedOnce
            // performs exactly one refresh and one challenge, not two challenges.
            assertEquals(before + 2, server.requestCount)
            assertEquals(listOf("$refreshPath ", "$challengePath Bearer access-1"), f.events.toList())
            assertFalse(f.events.any { it.startsWith("$ackPath ") })
            f.challengeFamily = family
            f.advance(850_000)
            val accepted = remote.issueChallengeOnce(session, fields)
            assertEquals(family, accepted.familyId)
            assertEquals(2, f.refreshes)
            assertEquals(before + 4, server.requestCount)
            assertEquals(listOf("$refreshPath ", "$challengePath Bearer access-1", "$refreshPath ", "$challengePath Bearer access-2"), f.events.toList())
            assertFalse(f.events.any { it.startsWith("$ackPath ") })
        }
    }

    @Test fun wrongDeploymentIdentityAndCertificateHostnameFailClosed() = runBlocking {
        MockWebServer().use { server ->
            val f = Fixture(server)
            val (m, session) = f.manager()
            val remote = SessionPairDeliveryAckRemote(m, session, f.address, deployment, family)
            f.challengeDeployment = fields.groupId
            try { remote.issueChallengeOnce(session,fields); fail("unprovisioned deployment") }
            catch (_: TrustedPairJoinException) { }
            val before = server.requestCount
            try { remote.issueChallengeOnce(SessionState.SignedIn(f.address,user,"recipient"),fields); fail("foreign session accepted") }
            catch (_: TrustedPairJoinException) { }
            assertEquals(before, server.requestCount)
            val wrong = ServerAddress.parse("https://127.0.0.1:${server.port}", false)
            val (other, otherSession) = f.manager(wrong)
            val wrongHostRemote = SessionPairDeliveryAckRemote(other, otherSession, wrong, deployment, family)
            try { wrongHostRemote.issueChallengeOnce(otherSession,fields); fail("wrong certificate hostname accepted") }
            catch (e: ApiException) { assertEquals(ApiException.NETWORK, e.code) }
            assertEquals(before, server.requestCount)
        }
    }

}
