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
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Paths
import java.security.SecureRandom
import java.time.Instant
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

@Serializable
private data class NativeCrossProcessTakeReady(
    val version: Int,
    val run: String,
    @SerialName("publication_sha256") val publicationSHA: String,
)

@Serializable
private data class NativeCrossProcessTakeDone(
    val version: Int,
    val run: String,
    @SerialName("provision_sha256") val provisionSHA: String,
    @SerialName("publication_sha256") val publicationSHA: String,
    val binding: String,
    @SerialName("artifact_sha256") val artifactSHA: String,
    @SerialName("manifest_sha256") val manifestSHA: String,
    val epoch: Int,
)

@Serializable
private data class NativeCrossProcessPublishDone(
    val version: Int,
    val run: String,
    val binding: String,
    @SerialName("manifest_sha256") val manifestSHA: String,
    @SerialName("owner_signature") val ownerSignature: String,
    @SerialName("published_at_micros") val publishedAt: String,
    @SerialName("expires_at_micros") val expiresAt: String,
)

private data class NativeOwnerArtifactWitness(val binding: String, val artifactSHA: String, val manifestSHA: String)

/**
 * Opt-in companion of the actual Go synthetic PG fixture. The trusted parent
 * supplies a fresh owned local root and run UUID (not server/challenge data).
 * Only proves native public-key proposal, fixture-pinned provisioning and
 * actual Android SessionManager HTTPS refresh and recipient native KeyPackage
 * publication and owner native-signed TAKE through the existing isolated API,
 * then actual ephemeral native owner Commit/Welcome/Tree creation and PUBLISH. No
 * recipient join, ACK or admission.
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

    private suspend fun takeRecipientPackage(
        root: File,
        provision: NativePublicProvision,
        control: NativePrivateControl,
        sessions: SessionManager,
        client: OkHttpClient,
        ownerSeed: ByteArray,
        published: NativeCrossProcessDone,
        files: NativeRendezvousFiles,
    ): NativeOwnerArtifactWitness {
        val session = sessions.state.value as SessionState.SignedIn
        val api = SessionTrustApi(sessions, session)
        val checkSession = { api.assertCurrentSession(session) }
        val account = provision.ownerUser
        val deviceId = provision.ownerDevice
        val server = provision.origin
        val expectedKey = provision.ownerKey.hexToByteArray()
        require(session.userId == account && session.server.toString() == server)
        require(DeviceIdentityCrypto.derivePublicKey(ownerSeed).contentEquals(expectedKey))
        val remote = sessions.authorized(session) { device(it, deviceId) }.body
        val ownerVersion = sessions.authorized(session) { deviceTrust(it, account) }.body
        val peerVersion = sessions.authorized(session) { deviceTrust(it, provision.recipientUser) }.body
        require(remote.deviceId == deviceId && remote.publicKey == Base64.getEncoder().encodeToString(expectedKey) && remote.algorithm == "ed25519" && remote.revokedAt == null)
        require(ownerVersion.userId == account && ownerVersion.version == provision.ownerTrust.toLong() &&
            peerVersion.userId == provision.recipientUser && peerVersion.version == provision.recipientTrust.toLong())
        checkSession()
        val identityCipher = SyntheticJceCipher()
        val ownTrustCipher = SyntheticJceCipher()
        val peerTrustCipher = SyntheticJceCipher()
        val clients = Files.createTempDirectory(root.toPath(), "owner-client-").toFile()
        try {
            val identity = EncryptedFileDeviceIdentityStore(File(clients, "identity"), server, account, identityCipher,
                random = object : SecureRandom() {
                    override fun nextBytes(bytes: ByteArray) { require(bytes.size == ownerSeed.size); ownerSeed.copyInto(bytes) }
                }, newDeviceId = { deviceId })
            val local = identity.create()
            ownerSeed.fill(0)
            require(local.deviceId == deviceId && local.publicKey.contentEquals(expectedKey))
            val registered = identity.markRegistered(deviceId, expectedKey, remote.enrolledAt)
            val ownTrust = DeviceTrustManager(TrustStore(File(clients, "own-trust"), server, account, account, ownTrustCipher, checkSession),
                api, NativeTrust, IdentityTrustSigner(identity), server, account)
            val peerTrust = DeviceTrustManager(TrustStore(File(clients, "peer-trust"), server, account, provision.recipientUser, peerTrustCipher, checkSession),
                api, NativeTrust, IdentityTrustSigner(identity), server, account, provision.recipientUser)
            // Synthetic pinned bootstrap only, consistent with actual prior recipient
            // device GET and publication plus current Auth trust-version GET above.
            fun bootstrap(user: String, device: String, key: String, version: Int) =
                """{"user_id":"$user","version":$version,"entries":[{"device_id":"$device","public_key":"$key","revoked":false}],"challenge_tombstones":[]}"""
            val ownAccepted = ownTrust.bootstrap(session, bootstrap(account, deviceId, provision.ownerKey, provision.ownerTrust))
            val peerAccepted = peerTrust.bootstrap(session, bootstrap(provision.recipientUser, provision.recipientDevice, provision.recipientKey, provision.recipientTrust))
            require(PairDeliveryManifest.activeDeviceKey(ownAccepted, account, deviceId).contentEquals(expectedKey))
            require(PairDeliveryManifest.activeDeviceKey(peerAccepted, provision.recipientUser, provision.recipientDevice).toHexString() == provision.recipientKey)
            val ownSnapshot = ownTrust.status(session)
            val peerSnapshot = peerTrust.status(session)
            require(ownSnapshot.accepted == ownAccepted && ownSnapshot.pending == null && peerSnapshot.accepted == peerAccepted && peerSnapshot.pending == null)
            suspend fun gate() {
                checkSession()
                require(identity.load() == registered && ownTrust.status(session) == ownSnapshot && peerTrust.status(session) == peerSnapshot)
                checkSession()
            }
            val origin = ServerAddress.parse(server, false)
            val fields = PairDeliveryTakeFields(provision.room, provision.group, deviceId, provision.recipientDevice,
                provision.ownerTrust.toLong(), provision.recipientTrust.toLong())
            val clock = { Instant.now().let { it.epochSecond * 1_000_000L + it.nano / 1_000 } }
            val transport = NativePairTakeTransport(client, sessions, session, origin)
            val challenge = transport.challenge(fields, ::gate)
            gate()
            val tr = PairDeliveryTakeTranscript.build(fields, account, provision.recipientUser, origin, provision.deployment, control.ownerFamily, challenge, clock())
            val sig = identity.signDeliveryTake(registered, tr, checkSession, clock)
            val taken = try { transport.take(tr, sig, provision.recipientUser, clock, ::gate) }
                finally { sig.fill(0) }
            try {
                gate()
                require(taken.reference == published.recipientRef && taken.wireDigest == published.recipientDigest &&
                    taken.notBeforeMicros / 1_000_000L == published.notBefore.toLong() && taken.notAfterMicros / 1_000_000L == published.notAfter.toLong())
                // Native peer trust verifies the exact taken MLS credential/wire
                // and reference, independently of server structural validation.
                val metadata = Json.parseToJsonElement(peerTrust.keyPackageMetadata(session, provision.recipientDevice, taken.wire.toHexString())).jsonObject
                fun field(name: String) = metadata.getValue(name).jsonPrimitive.content
                require(field("ref") == taken.reference && field("user_id") == provision.recipientUser && field("device_id") == provision.recipientDevice &&
                    field("trust_version") == provision.recipientTrust.toString() && field("not_before") == published.notBefore && field("not_after") == published.notAfter && field("last_resort") == "false")
                gate()
                require(taken.expiresAtMicros > clock())
                // No legacy fallback. The exact already-consumed native KP is
                // used once against current room-bound owner/peer trust state.
                val created = identity.createRoomBoundMlsPair(registered, ownAccepted.stateJson, peerAccepted.stateJson,
                    provision.recipientUser, provision.recipientDevice, provision.group, provision.room, taken.wire, checkSession)
                try {
                    gate()
                    val context = created.session.roomBoundContext(ownAccepted.stateJson, peerAccepted.stateJson)
                    require(context.roomId == provision.room && context.groupId == provision.group && context.selfDeviceId == deviceId &&
                        context.epoch == PairDeliveryManifest.INITIAL_EPOCH)
                    require(created.commit.size in 1..64 * 1024 && created.welcome.size in 1..64 * 1024 && created.ratchetTree.size in 1..128 * 1024)
                    val scope = PairDeliveryManifestScope(taken.binding, provision.room, provision.group, account, deviceId,
                        provision.recipientUser, provision.recipientDevice, provision.ownerTrust.toLong(), provision.recipientTrust.toLong(),
                        taken.reference, taken.wireDigest)
                    val manifestSHA = DeviceIdentityCrypto.sha256Hex(PairDeliveryManifest.statement(scope, created.commit, created.welcome, created.ratchetTree))
                    // Test-only fixed public wire file: length-prefixed ordered
                    // native artifacts. No key, session state, token or plaintext.
                    val packed = ByteBuffer.allocate(12 + created.commit.size + created.welcome.size + created.ratchetTree.size)
                        .putInt(created.commit.size).put(created.commit)
                        .putInt(created.welcome.size).put(created.welcome)
                        .putInt(created.ratchetTree.size).put(created.ratchetTree).array()
                    try {
                        val artifactSHA = DeviceIdentityCrypto.sha256Hex(packed)
                        gate()
                        require(taken.expiresAtMicros > clock())
                        files.writePublic(NativeRendezvousFiles.PublicStage.OWNER_ARTIFACTS, packed)
                        gate()
                        withTimeout(5_000) { while (!files.signalPresent(NativeRendezvousFiles.SignalStage.PUBLISH_READY)) delay(20) }
                        val readyRaw = files.readSignal(NativeRendezvousFiles.SignalStage.PUBLISH_READY)
                        val ready = NativeCrossProcessTakeReady(1, published.run, artifactSHA) // exact artifact-SHA rendezvous checkpoint, not authorization
                        require(Json.encodeToString(NativeCrossProcessTakeReady.serializer(), ready).encodeToByteArray().contentEquals(readyRaw))
                        suspend fun publishGate() {
                            gate()
                            require(created.session.roomBoundContext(ownAccepted.stateJson, peerAccepted.stateJson) == context)
                        }
                        val pubChallenge = transport.publishChallenge(scope, manifestSHA, ::publishGate)
                        publishGate()
                        val publication = PairDeliveryPublishTranscript.build(scope, created.commit, created.welcome, created.ratchetTree,
                            origin, provision.deployment, control.ownerFamily, taken.expiresAtMicros, pubChallenge, clock())
                        require(publication.manifestDigest == manifestSHA)
                        val signatures = identity.signDeliveryPublish(registered, publication, checkSession, clock)
                        try {
                            val receipt = transport.publish(publication, signatures, created.commit, created.welcome, created.ratchetTree, clock, ::publishGate)
                            publishGate()
                            val done = NativeCrossProcessPublishDone(1, published.run, receipt.binding, receipt.manifestDigest,
                                signatures.stable.toHexString(), receipt.publishedAtMicros.toString(), receipt.expiresAtMicros.toString())
                            files.writeSignal(NativeRendezvousFiles.SignalStage.PUBLISH_DONE, Json.encodeToString(NativeCrossProcessPublishDone.serializer(), done).encodeToByteArray())
                        } finally { signatures.wipe() }
                        return NativeOwnerArtifactWitness(taken.binding, artifactSHA, manifestSHA)
                    } finally { packed.fill(0) }
                } finally {
                    // Owner state is deliberately ephemeral in this step; no
                    // durable owner journal or permission to send is claimed.
                    try { created.session.destroy() } finally {
                        created.commit.fill(0); created.welcome.fill(0); created.ratchetTree.fill(0)
                    }
                }
            } finally { taken.wire.fill(0) }
        } finally {
            for (cipher in listOf(identityCipher, ownTrustCipher, peerTrustCipher)) {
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
            val proposal = NativePublicProvisionCodec.proposal(run, ownerSeed, recipientSeed)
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
                val owner = refresh(control.ownerUser, control.ownerRefresh)
                val recipient = refresh(control.recipientUser, control.recipientRefresh)
                val published = publishRecipientPackage(root.toFile(), provision, recipient, recipientSeed, ready.provisionSHA)
                val publicationRaw = Json.encodeToString(NativeCrossProcessDone.serializer(), published).encodeToByteArray()
                val publicationSHA = DeviceIdentityCrypto.sha256Hex(publicationRaw)
                files.writeSignal(NativeRendezvousFiles.SignalStage.PUBLISHED, publicationRaw)
                withTimeout(5_000) { while (!files.signalPresent(NativeRendezvousFiles.SignalStage.TAKE_READY)) delay(20) }
                val takeReadyRaw = files.readSignal(NativeRendezvousFiles.SignalStage.TAKE_READY)
                val takeReady = NativeCrossProcessTakeReady(1, run, publicationSHA)
                require(Json.encodeToString(NativeCrossProcessTakeReady.serializer(), takeReady).encodeToByteArray().contentEquals(takeReadyRaw))
                val artifact = takeRecipientPackage(root.toFile(), provision, control, owner, client, ownerSeed, published, files)
                val done = NativeCrossProcessTakeDone(4, run, ready.provisionSHA, publicationSHA, artifact.binding,
                    artifact.artifactSHA, artifact.manifestSHA, PairDeliveryManifest.INITIAL_EPOCH.toInt())
                files.writeSignal(NativeRendezvousFiles.SignalStage.DONE, Json.encodeToString(NativeCrossProcessTakeDone.serializer(), done).encodeToByteArray())
            } finally {
                client.connectionPool.evictAll()
                client.dispatcher.executorService.shutdown()
            }
        } finally { ownerSeed.fill(0); recipientSeed.fill(0) }
    }
}
