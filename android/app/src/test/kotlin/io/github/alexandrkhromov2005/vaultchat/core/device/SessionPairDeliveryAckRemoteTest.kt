package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustDto
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustPublishRequest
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
import java.security.SecureRandom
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
    private val statusChallengePath = "/pair-delivery/owner-manifest-status/challenge"
    private val statusPath = "/pair-delivery/owner-manifest-status"
    private val statusNow = 1_700_000_000_000_000L
    private val statusScope = PairDeliveryManifestScope("11".repeat(32),room,fields.groupId,owner,
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01",user,"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01",3L,7L,"ab".repeat(32),"cd".repeat(32))
    private val statusPrior = PairDeliveryPublishReceipt(statusScope.binding,
        "7496cab59cd9edf15c09a29239a08d50c0d991e55d560f34a8319aeb63beb0ab", statusNow,statusNow+90_000_000L)
    private val statusFields = PairDeliveryAckFields(room,fields.groupId,statusScope.ownerDeviceId,statusScope.recipientDeviceId,3,7,
        statusScope.binding,statusScope.reference,statusPrior.manifestDigest)
    private val statusFieldJson = """{"fields":{"group_id":"${fields.groupId}","owner_device_id":"${statusScope.ownerDeviceId}","recipient_device_id":"${statusScope.recipientDeviceId}","owner_trust":"3","recipient_trust":"7"},"binding":"${b64(statusFields.binding)}","reference":"${b64(statusFields.reference)}","manifest":"${b64(statusFields.manifestDigest)}"}"""
    private val statusChallenge = PairDeliveryManifestStatusChallenge(deployment,family,room,owner,user,
        "9e751cf4b6c15ba2df52ee14bab28bdfc27a8f2e835fb240d6363b2b29110fe6","22".repeat(32),statusNow+60_000_000L)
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

    private inner class Fixture(val server: MockWebServer, private val actor: String = user) {
        private val http = tls(server)
        private val gateway = Gateway(http)
        @Volatile var now = Instant.parse("2026-10-27T12:00:00Z")
        var elapsed = 1_000_000L
        @Volatile var refreshes = 0
        @Volatile var responseCode = 200
        @Volatile var challengeDeployment = deployment
        @Volatile var challengeFamily = family
        @Volatile var ownerStatusResponse = ""
        @Volatile var statusRequest = ""
        @Volatile var challengeRequest = ""
        @Volatile var onStatusChallenge: () -> Unit = {}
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
                            reply(200, """{"user_id":"$actor","token_type":"Bearer","access_token":"access-$n","refresh_token":"refresh-$n","access_expires_at":"${now.plusSeconds(900)}","refresh_expires_at":"${now.plusSeconds(86400)}"}""")
                        }
                        challengePath -> reply(200, """{"challenge":{"deployment":"$challengeDeployment","family":"$challengeFamily","room_id":"$room","owner_user_id":"$owner","recipient_user_id":"$user","intent_digest":"${b64("77".repeat(32))}","nonce":"${b64(submission.nonce)}","expires_at_unix_micros":"1700000060000000"}}""")
                        statusChallengePath -> {
                            challengeRequest = request.body?.utf8().orEmpty()
                            onStatusChallenge()
                            reply(200,"""{"challenge":{"deployment":"$challengeDeployment","family":"$challengeFamily","room_id":"$room","owner_user_id":"$owner","recipient_user_id":"$user","intent_digest":"${b64(statusChallenge.intentDigest)}","nonce":"${b64(statusChallenge.nonce)}","expires_at_unix_micros":"${statusChallenge.expiresAtMicros}"}}""")
                        }
                        statusPath -> {
                            statusRequest = request.body?.utf8().orEmpty()
                            if (responseCode == 307) MockResponse.Builder().code(307).addHeader("Location", "https://localhost:${server.port}/forbidden-redirect").build()
                            else if (responseCode != 200) reply(responseCode,"""{"error":{"code":"unauthenticated","message":"synthetic response"}}""")
                            else reply(200,ownerStatusResponse)
                        }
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
            val store = Mem(StoredSession(origin.toString(), actor, "recipient", "refresh-0"))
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


    private class MemTrust(@Volatile var snapshot: DeviceTrustSnapshot) : DeviceTrustStore {
        override suspend fun load() = snapshot
        override suspend fun compareAndWrite(expected: DeviceTrustSnapshot, replacement: DeviceTrustSnapshot): DeviceTrustSnapshot =
            error("unexpected trust mutation")
    }

    private fun accepted(subject: String, device: String, version: Long, key: ByteArray, revoked: Boolean = false) =
        DeviceTrustSnapshot(DeviceTrustAccepted("""{"user_id":"$subject","version":$version,"entries":[{"device_id":"$device","public_key":"${key.toHexString()}","revoked":$revoked}]}""",version.toULong()),null)

    private fun trust(manager: SessionManager, session: SessionState.SignedIn, subject: String, store: MemTrust,
        identity: EncryptedFileDeviceIdentityStore): DeviceTrustManager = DeviceTrustManager(store,object: DeviceTrustApi {
        override fun isCurrentSession(session: SessionState.SignedIn) = manager.state.value === session
        override suspend fun get(session: SessionState.SignedIn,userId: String): DeviceTrustDto = error("unexpected trust network")
        override suspend fun publish(session: SessionState.SignedIn,request: DeviceTrustPublishRequest): DeviceTrustDto = error("unexpected trust mutation")
    },NativeTrust,IdentityTrustSigner(identity),session.server.toString(),session.userId,subject)

    @Test fun privateOwnerStatusHttpsVerifiesExactSignedHistoricalReceiptAndNeverRetries(): Unit = runBlocking {
        MockWebServer().use { server ->
            val f = Fixture(server,owner)
            val (m,session) = f.manager()
            val cipher = SyntheticJceCipher()
            val identityStore = EncryptedFileDeviceIdentityStore(folder.newFolder(),f.address.toString(),owner,cipher,
                random=object: SecureRandom(){override fun nextBytes(bytes:ByteArray){bytes.fill(1)}},newDeviceId={statusScope.ownerDeviceId})
            val local=identityStore.create()
            val identity=identityStore.markRegistered(local.deviceId,local.publicKey,"2026-12-18T12:00:00Z")
            val peerSeed=ByteArray(32){2}
            val peerKey=DeviceIdentityCrypto.derivePublicKey(peerSeed)
            val stable=PairDeliveryAckTranscript.stableStatement(statusFields,owner,user)
            val peerSig=DeviceIdentityCrypto.signMessage(stable,peerSeed)
            peerSeed.fill(0)
            val stableDigest=DeviceIdentityCrypto.sha256Hex(stable)
            stable.fill(0)
            val ack = PairDeliveryAckReceipt(statusFields.binding,statusFields.manifestDigest,stableDigest,peerSig.toHexString(),statusNow+1,statusPrior.expiresAtMicros)
            peerSig.fill(0)
            val valid = """{"result":{"room_id":"$room","owner_user_id":"$owner","recipient_user_id":"$user","fields":$statusFieldJson,"epoch":"1","phase":"MANIFEST_OBSERVATION_PHASE_ACKNOWLEDGED","published_at_unix_micros":"$statusNow","observed_at_unix_micros":"${statusNow+3}","expires_at_unix_micros":"${statusPrior.expiresAtMicros}","ack":{"binding":"${b64(ack.binding)}","manifest":"${b64(ack.manifestDigest)}","ack_digest":"${b64(ack.ackDigest)}","recipient_signature":"${b64(ack.recipientSignature)}","acknowledged_at_unix_micros":"${ack.acknowledgedAtMicros}","expires_at_unix_micros":"${ack.expiresAtMicros}"}}}"""
            f.ownerStatusResponse=valid
            val own = MemTrust(accepted(owner,statusScope.ownerDeviceId,3,identity.publicKey))
            val peer = MemTrust(accepted(user,statusScope.recipientDeviceId,7,peerKey))
            val ownManager=trust(m,session,owner,own,identityStore)
            val peerManager=trust(m,session,user,peer,identityStore)
            val remote=SessionPairDeliveryOwnerManifestStatusRemote(m,session,f.address,deployment,family)
            suspend fun observe()=remote.observeOnce(statusScope,statusPrior,identityStore,identity,ownManager,peerManager){statusNow+3}
            val result=observe()
            assertEquals(ack,result.ack)
            assertEquals(PairManifestObservationPhase.ACKNOWLEDGED,result.phase)
            assertEquals(listOf("$refreshPath ","$statusChallengePath Bearer access-1","$statusPath Bearer access-1"),f.events.toList())
            assertEquals("""{"room_id":"$room","fields":$statusFieldJson}""",f.challengeRequest)
            val transcript=PairDeliveryManifestStatusTranscript.build(statusScope,statusPrior,f.address,deployment,family,statusChallenge,statusNow+3)
            val proofSeed=ByteArray(32){1}
            val proof=DeviceIdentityCrypto.signMessage(transcript.outerStatement(),proofSeed)
            proofSeed.fill(0)
            try {
                val expectedRequest = """{"room_id":"$room","fields":$statusFieldJson,"nonce":"${b64(statusChallenge.nonce)}","signature":"${b64(proof.toHexString())}"}"""
                assertEquals(expectedRequest,f.statusRequest)
                assertEquals(expectedRequest,okio.Buffer().also(PairDeliveryAckWire.ownerStatusRequest(transcript,proof)::writeTo).readUtf8())
                for (invalid in listOf(ByteArray(63){1},ByteArray(65){1},ByteArray(64))) {
                    assertThrows(TrustedPairJoinException::class.java) { PairDeliveryAckWire.ownerStatusRequest(transcript,invalid) }
                }
            } finally {proof.fill(0)}
            for (status in listOf(401,307)) {
                f.responseCode=status
                val before=server.requestCount
                try { observe();fail("unexpected successful status") } catch(e:ApiException){assertEquals(status,e.status)}
                assertEquals(before+2,server.requestCount)
                assertEquals(1,f.refreshes)
                assertEquals("$statusPath Bearer access-1",f.events.last())
            }
            f.responseCode=200
            f.ownerStatusResponse=valid.replace(b64(ack.ackDigest),b64("ff".repeat(32)))
            try {observe();fail("foreign ACK digest accepted")} catch(_:TrustedPairJoinException){}
            f.ownerStatusResponse=valid
            f.challengeFamily=fields.groupId
            val beforeFamily=server.requestCount
            try {observe();fail("foreign family accepted")} catch(_:TrustedPairJoinException){}
            assertEquals(beforeFamily+1,server.requestCount)
            assertEquals("$statusChallengePath Bearer access-1",f.events.last())
            f.challengeFamily=family
            f.challengeDeployment=fields.groupId
            val beforeDeployment=server.requestCount
            try {observe();fail("foreign deployment accepted")} catch(_:TrustedPairJoinException){}
            assertEquals(beforeDeployment+1,server.requestCount)
            f.challengeDeployment=deployment
            f.onStatusChallenge={peer.snapshot=accepted(user,statusScope.recipientDeviceId,7,peerKey,revoked=true)}
            val beforeTrust=server.requestCount
            try {observe();fail("changed peer trust accepted")} catch(_:TrustedPairJoinException){}
            assertEquals(beforeTrust+1,server.requestCount)
            assertEquals("$statusChallengePath Bearer access-1",f.events.last())
            peerKey.fill(0)
        }
    }
}
