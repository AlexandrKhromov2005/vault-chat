package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.sqlite.SQLiteDatabase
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
import org.robolectric.shadows.ShadowSQLiteConnection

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

@Serializable
private data class NativeCrossProcessAckDone(
    val version: Int,
    val run: String,
    @SerialName("ack_digest") val ackDigest: String,
    @SerialName("recipient_signature") val recipientSignature: String,
    @SerialName("acknowledged_at_micros") val acknowledgedAt: String,
    @SerialName("expires_at_micros") val expiresAt: String,
    @SerialName("owner_sealed_sha256") val ownerSealedSHA: String? = null,
)

/** Separate pending-only fixture checkpoint. Only local integrity digests
 * and exact bound metadata; neither artifact bytes nor server acceptance. */
@Serializable
private data class NativeOwnerPendingDone(
    val version: Int,
    val run: String,
    @SerialName("publication_sha256") val publicationSHA: String,
    val binding: String,
    @SerialName("manifest_sha256") val manifestSHA: String,
    @SerialName("sealed_sha256") val sealedSHA: String,
    @SerialName("bound_at_micros") val boundAt: String,
    @SerialName("expires_at_micros") val expiresAt: String,
    val epoch: Int,
    val generation: Int,
)

/** Separate persisted-PUBLISH-only final local witness, linked to exact
 * owner.pending and publish.done. No raw owner artifact export or ACK. */
@Serializable
private data class NativeOwnerPersistedPublishDone(
    val version: Int,
    val run: String,
    @SerialName("pending_sha256") val pendingSHA: String,
    @SerialName("publish_sha256") val publishSHA: String,
    @SerialName("sealed_sha256") val sealedSHA: String,
)

/** Separate persisted-owner READ/join-only local integrity witness. Neither
 * a native session, local ACK identity, nor proof of server admission. */
@Serializable
private data class NativePersistedRecipientPendingDone(
    val version: Int,
    val run: String,
    @SerialName("pending_sha256") val pendingSHA: String,
    @SerialName("publish_sha256") val publishSHA: String,
    @SerialName("owner_sealed_sha256") val ownerSealedSHA: String,
    @SerialName("recipient_db_sha256") val recipientDbSHA: String,
    val epoch: Int,
    val generation: Int,
)

/**
 * Owns only the synthetic fifth-mode owner fixture until recipient ACK.
 * Never exports keys, artifacts, journals or an admitted session. The
 * one-shot private status observation and before/after local readback run
 * outside the recipient's journal locks; the outer fixture always disposes
 * the retained owner, including failures.
 */
private class RetainedOwnerAfterAck : AutoCloseable {
    private var observe: (suspend (PairDeliveryAckReceipt) -> String)? = null
    private var dispose: (() -> Unit)? = null
    val retained: Boolean get() = dispose != null

    fun retain(observeAfterAck: suspend (PairDeliveryAckReceipt) -> String, cleanup: () -> Unit) {
        check(!retained && observe == null)
        dispose = cleanup
        observe = observeAfterAck
    }

    suspend fun observeAndReauthenticate(ack: PairDeliveryAckReceipt): String {
        val action = checkNotNull(observe)
        observe = null
        return action(ack)
    }

    override fun close() {
        observe = null
        val cleanup = dispose
        dispose = null
        cleanup?.invoke()
    }
}

private sealed interface NativeOwnerStageResult
private sealed interface NativeOwnerPublishedWitness : NativeOwnerStageResult {
    val binding: String
    val manifestSHA: String
    val receipt: PairDeliveryPublishReceipt
    val ownerSignature: String
}
private data class NativeOwnerArtifactWitness(
    override val binding: String, val artifactSHA: String, override val manifestSHA: String,
    override val receipt: PairDeliveryPublishReceipt, override val ownerSignature: String,
) : NativeOwnerPublishedWitness
private data class NativeOwnerPendingWitness(val done: NativeOwnerPendingDone) : NativeOwnerStageResult
private data class NativeOwnerPersistedPublishWitness(val done: NativeOwnerPersistedPublishDone) : NativeOwnerStageResult
private data class NativeOwnerPersistedReadWitness(
    val done: NativeOwnerPersistedPublishDone,
    val acknowledge: Boolean,
    override val binding: String, override val manifestSHA: String,
    override val receipt: PairDeliveryPublishReceipt, override val ownerSignature: String,
) : NativeOwnerPublishedWitness

/**
 * Opt-in companion of the actual Go synthetic PG fixture. The trusted parent
 * supplies a fresh owned local root and run UUID (not server/challenge data).
 * Only proves native public-key proposal, fixture-pinned provisioning and
 * actual Android SessionManager HTTPS refresh and recipient native KeyPackage
 * publication and owner native-signed TAKE through the existing isolated API,
 * then actual ephemeral native owner Commit/Welcome/Tree creation and PUBLISH,
 * recipient READ and delivery-bound native pending join/reopen, then real
 * registered-device ACK. No local acceptance transition or MLS admission.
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
        control: NativePrivateControl,
        client: OkHttpClient,
        files: NativeRendezvousFiles,
        retainedOwner: RetainedOwnerAfterAck?,
        onPublished: suspend (NativeCrossProcessDone) -> NativeOwnerStageResult,
    ) {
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
        val peerTrustCipher = SyntheticJceCipher()
        val wrappingCipher = SyntheticJceCipher()
        val pairCipher = SyntheticHistoricalReceiptCipher()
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
            fun wrapper(id: String, db: File): KeyPackageWrappingKeyStore {
                require(id == deviceId)
                return KeyPackageWrappingKeyStore(File(clients, "wrapping"), scope, db, wrappingCipher, checkSession)
            }
            val issue = KeyPackageIssuanceManager(server, account, account, session, identity, trust, ::journal, ::wrapper, checkSession)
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
                val published = NativeCrossProcessDone(2, provision.run, provisionSHA, issued.ref, digest, field("not_before"), field("not_after"))
                // Keep the actual local recipient identity, pending sealed KP and
                // wrapping cipher alive while the owner consumes and publishes.
                val stage = onPublished(published)
                checkSession()
                if (stage is NativeOwnerPendingWitness) {
                    // This independent run stops after owner durable pending.
                    // Recipient did not READ or consume the local sealed KP.
                    val retained = journal(deviceId).readPendingWire(issued.ref, provision.recipientTrust.toLong())
                        ?: error("missing retained recipient package")
                    try { require(retained.contentEquals(issued.wire)) } finally { retained.fill(0) }
                    require(!files.signalPresent(NativeRendezvousFiles.SignalStage.PUBLISH_READY) &&
                        !files.signalPresent(NativeRendezvousFiles.SignalStage.PUBLISH_DONE) &&
                        !files.signalPresent(NativeRendezvousFiles.SignalStage.READ_READY) &&
                        !files.signalPresent(NativeRendezvousFiles.SignalStage.ACK_READY) &&
                        !files.signalPresent(NativeRendezvousFiles.SignalStage.ACK_DONE))
                    files.writeSignal(NativeRendezvousFiles.SignalStage.DONE,
                        Json.encodeToString(NativeOwnerPendingDone.serializer(), stage.done).encodeToByteArray())
                    return
                }
                if (stage is NativeOwnerPersistedPublishWitness) {
                    // This independent run published exactly once from the
                    // authenticated existing owner journal. No recipient READ,
                    // local consume/join/ACK, or admission is attempted.
                    val retained = journal(deviceId).readPendingWire(issued.ref, provision.recipientTrust.toLong())
                        ?: error("missing retained recipient package")
                    try { require(retained.contentEquals(issued.wire)) } finally { retained.fill(0) }
                    require(files.signalPresent(NativeRendezvousFiles.SignalStage.OWNER_PENDING) &&
                        files.signalPresent(NativeRendezvousFiles.SignalStage.PUBLISH_READY) &&
                        files.signalPresent(NativeRendezvousFiles.SignalStage.PUBLISH_DONE) &&
                        !files.signalPresent(NativeRendezvousFiles.SignalStage.READ_READY) &&
                        !files.signalPresent(NativeRendezvousFiles.SignalStage.ACK_READY) &&
                        !files.signalPresent(NativeRendezvousFiles.SignalStage.ACK_DONE))
                    files.writeSignal(NativeRendezvousFiles.SignalStage.DONE,
                        Json.encodeToString(NativeOwnerPersistedPublishDone.serializer(), stage.done).encodeToByteArray())
                    return
                }
                val artifact = stage as NativeOwnerPublishedWitness
                if (artifact is NativeOwnerPersistedReadWitness) {
                    // Independent Go PG receipt/manifest verification before
                    // this test-only READ checkpoint; the file is not authority.
                    withTimeout(5_000) {
                        while (!files.signalPresent(NativeRendezvousFiles.SignalStage.READ_READY)) delay(20)
                    }
                    val readReady = NativeCrossProcessTakeReady(1, provision.run, artifact.done.publishSHA)
                    require(Json.encodeToString(NativeCrossProcessTakeReady.serializer(), readReady).encodeToByteArray()
                        .contentEquals(files.readSignal(NativeRendezvousFiles.SignalStage.READ_READY)))
                }
                val peerVersion = sessions.authorized(session) { deviceTrust(it, provision.ownerUser) }.body
                require(peerVersion.userId == provision.ownerUser && peerVersion.version == provision.ownerTrust.toLong())
                val peerTrust = DeviceTrustManager(
                    TrustStore(File(clients, "peer-trust"), server, account, provision.ownerUser, peerTrustCipher, checkSession),
                    api, NativeTrust, IdentityTrustSigner(identity), server, account, provision.ownerUser,
                )
                // Explicit independently pinned synthetic fixture bootstrap, not
                // a production remote trust-list substitute. Auth READ also
                // verifies the owner key under current server trust.
                val peerAccepted = peerTrust.bootstrap(session, """{"user_id":"${provision.ownerUser}","version":${provision.ownerTrust},"entries":[{"device_id":"${provision.ownerDevice}","public_key":"${provision.ownerKey}","revoked":false}],"challenge_tombstones":[]}""")
                val ownSnapshot = trust.status(session)
                val peerSnapshot = peerTrust.status(session)
                val ownAccepted = requireNotNull(ownSnapshot.accepted)
                require(ownSnapshot.pending == null && peerSnapshot.pending == null && peerSnapshot.accepted == peerAccepted)
                require(ownAccepted.version.toLong() == provision.recipientTrust.toLong() && peerAccepted.version.toLong() == provision.ownerTrust.toLong())
                require(PairDeliveryManifest.activeDeviceKey(ownAccepted, account, deviceId).contentEquals(expectedKey))
                val ownerKey = PairDeliveryManifest.activeDeviceKey(peerAccepted, provision.ownerUser, provision.ownerDevice)
                require(ownerKey.toHexString() == provision.ownerKey)
                suspend fun gate() {
                    checkSession()
                    require(identity.load() == registered && trust.status(session) == ownSnapshot && peerTrust.status(session) == peerSnapshot)
                    checkSession()
                }
                gate()
                val pendingWire = journal(deviceId).readPendingWire(issued.ref, provision.recipientTrust.toLong()) ?: error("missing retained package")
                try { require(DeviceIdentityCrypto.sha256Hex(pendingWire) == digest) } finally { pendingWire.fill(0) }
                val delivery = PairDeliveryManifestScope(artifact.binding, provision.room, provision.group, provision.ownerUser, provision.ownerDevice,
                    account, deviceId, provision.ownerTrust.toLong(), provision.recipientTrust.toLong(), issued.ref, digest)
                val origin = ServerAddress.parse(server, false)
                val clock = { Instant.now().let { it.epochSecond * 1_000_000L + it.nano / 1_000 } }
                val transport = NativePairTakeTransport(client, sessions, session, origin)
                val challenge = transport.readChallenge(delivery, artifact.manifestSHA, ::gate)
                gate()
                val proof = PairDeliveryReadTranscript.build(delivery, artifact.receipt, origin, provision.deployment, control.recipientFamily, challenge, clock())
                val sig = identity.signDeliveryRead(registered, proof, checkSession, clock)
                val received = try { transport.read(proof, sig, clock, ::gate) } finally { sig.fill(0) }
                try {
                    gate()
                    val wire = received.manifest
                    // Compare the exact native owner's public artifact framing and
                    // signature from the same verified publication, not a local mock.
                    if (artifact is NativeOwnerArtifactWitness) {
                        val packed = ByteBuffer.allocate(12 + wire.commit.size + wire.welcome.size + wire.ratchetTree.size)
                            .putInt(wire.commit.size).put(wire.commit).putInt(wire.welcome.size).put(wire.welcome).putInt(wire.ratchetTree.size).put(wire.ratchetTree).array()
                        try { require(DeviceIdentityCrypto.sha256Hex(packed) == artifact.artifactSHA) } finally { packed.fill(0) }
                    }
                    // Persisted-owner mode has no artifact file. Exact
                    // receipt/manifest and signature bind the actual received
                    // bytes; independently verify the registered owner key.
                    require(wire.ownerSignature.toHexString() == artifact.ownerSignature)
                    proof.verifyManifest(wire, received.publishedAtMicros, received.expiresAtMicros, ownerKey, clock()).wipe()
                    fun pairStore() = PairStateWrappingKeyStore(File(clients, "pair-keys"), File(clients, "pair-journal"), server, account, deviceId,
                        provision.ownerUser, provision.ownerDevice, provision.room, provision.group, pairCipher, checkSession)
                    fun joinManager() = TrustedPairJoinManager(server, account, provision.ownerUser, session, identity, trust, peerTrust, ::journal, ::wrapper, checkSession)
                    // Match real rollback-journal durability; Robolectric's
                    // test-only default is MEMORY/OFF. Production guard unchanged.
                    ShadowSQLiteConnection.setDefaultJournalMode("DELETE")
                    ShadowSQLiteConnection.setDefaultSyncMode("FULL")
                    try {
                        val store = pairStore()
                        val wrong = wire.ownerSignature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
                        try {
                            try { joinManager().installDeliveryJoin(wire.copy(ownerSignature = wrong), store); fail("wrong owner signature installed") }
                            catch (_: TrustedPairJoinException) { }
                        } finally { wrong.fill(0) }
                        require(!store.journalDatabaseFile.exists())
                        val unchanged = journal(deviceId).readPendingWire(issued.ref, provision.recipientTrust.toLong()) ?: error("invalid signature consumed package")
                        try { require(DeviceIdentityCrypto.sha256Hex(unchanged) == digest) } finally { unchanged.fill(0) }
                        gate()
                        val pending = joinManager().installDeliveryJoin(wire, store)
                        require(pending.binding == PairDeliveryJoinBinding(artifact.binding, artifact.manifestSHA, provision.ownerTrust.toLong()) &&
                            pending.consumedReference == issued.ref && pending.keyPackageWireDigest == digest && pending.recipientTrust == provision.recipientTrust.toLong())
                        PairDeliveryManifest.digest(pending.localAckIdentity)
                        require(journal(deviceId).readPendingWire(issued.ref, provision.recipientTrust.toLong()) == null)
                        val claim = journal(deviceId).readPairClaim(scope, store.journalScopeDigest)
                        require(claim.ref == issued.ref && claim.wireDigest == digest && claim.trustVersion == provision.recipientTrust.toLong())
                        fun pendingDatabaseDigest(): String {
                            val file = pairStore().journalDatabaseFile
                            require(file.length() in 1L..2_097_152L)
                            val bytes = file.readBytes()
                            try { require(bytes.size <= 2_097_152); return DeviceIdentityCrypto.sha256Hex(bytes) } finally { bytes.fill(0) }
                        }
                        val persistedReadBefore = if (artifact is NativeOwnerPersistedReadWitness) pendingDatabaseDigest() else null
                        // Independent manager/store instance reopens existing-only
                        // sealed native state twice, no reprocessing or live session.
                        repeat(2) { require(joinManager().recoverDeliveryJoin(provision.room, provision.ownerDevice, provision.group, pairStore()) == pending) }
                        try { joinManager().installDeliveryJoin(wire, pairStore()); fail("duplicate native join accepted") }
                        catch (_: PairStateJournalRowsException) { }
                        require(joinManager().recoverDeliveryJoin(provision.room, provision.ownerDevice, provision.group, pairStore()) == pending)
                        gate()
                        val joinedRaw = if (artifact is NativeOwnerPersistedReadWitness) {
                            // v3 exact pending state before any ACK. The real native
                            // existing-only recovery above recomputes the
                            // binding/manifest/claim and never exposes a session.
                            // This additional private test observation ensures
                            // no historical ACK row or writable message queues.
                            val currentStore = pairStore()
                            PairStateOwnerLock(currentStore).withLock {
                                PairStateDeliveryJournal.openExisting(currentStore.journalDatabaseFile).use { db ->
                                    db.beginTransaction()
                                    try {
                                        PairStateJournalSchema.validateDeliveryJoinPending(db)
                                        db.rawQuery("SELECT phase,generation,epoch,delivery_binding,manifest_digest,consumed_ref,wire_digest FROM main.pair_state WHERE id=1", null).use { cursor ->
                                            require(cursor.moveToFirst() && cursor.getString(0) == "join-ack-pending" &&
                                                cursor.getLong(1) == 1L && cursor.getString(3) == artifact.binding &&
                                                cursor.getString(4) == artifact.manifestSHA && cursor.getString(5) == issued.ref &&
                                                cursor.getString(6) == digest)
                                            val epoch = cursor.getBlob(2)
                                            try { require(epoch.contentEquals(ByteBuffer.allocate(8).putLong(1L).array()) && !cursor.moveToNext()) }
                                            finally { epoch.fill(0) }
                                        }
                                        for (table in listOf("inbox", "outbox")) {
                                            db.rawQuery("SELECT 1 FROM main.$table LIMIT 1", null).use { require(!it.moveToFirst()) }
                                        }
                                        db.setTransactionSuccessful()
                                    } finally { db.endTransaction() }
                                }
                            }
                            gate()
                            require(pairCipher.ordinaryEncryptCalls == 3 && pairCipher.existingSealCalls == 0 &&
                                pendingDatabaseDigest() == persistedReadBefore &&
                                journal(deviceId).readPendingWire(issued.ref, provision.recipientTrust.toLong()) == null &&
                                !files.signalPresent(NativeRendezvousFiles.SignalStage.ACK_READY) &&
                                !files.signalPresent(NativeRendezvousFiles.SignalStage.ACK_DONE))
                            val final = NativePersistedRecipientPendingDone(8, provision.run, artifact.done.pendingSHA,
                                artifact.done.publishSHA, artifact.done.sealedSHA, requireNotNull(persistedReadBefore), 1, 1)
                            val raw = Json.encodeToString(NativePersistedRecipientPendingDone.serializer(), final).encodeToByteArray()
                            if (!artifact.acknowledge) {
                                files.writeSignal(NativeRendezvousFiles.SignalStage.DONE, raw)
                                return
                            }
                            raw
                        } else {
                            val ephemeral = artifact as NativeOwnerArtifactWitness
                            val publicationSHA = DeviceIdentityCrypto.sha256Hex(Json.encodeToString(NativeCrossProcessDone.serializer(), published).encodeToByteArray())
                            val joined = NativeCrossProcessTakeDone(5, provision.run, provisionSHA, publicationSHA, artifact.binding,
                                ephemeral.artifactSHA, artifact.manifestSHA, PairDeliveryManifest.INITIAL_EPOCH.toInt())
                            Json.encodeToString(NativeCrossProcessTakeDone.serializer(), joined).encodeToByteArray()
                        }
                        // Independent Go PG READ and exact pending checkpoint
                        // before any ACK. No local native ACK identity escapes.
                        files.writeSignal(NativeRendezvousFiles.SignalStage.DONE, joinedRaw)
                        withTimeout(5_000) { while (!files.signalPresent(NativeRendezvousFiles.SignalStage.ACK_READY)) delay(20) }
                        val ackReady = NativeCrossProcessTakeReady(1, provision.run, DeviceIdentityCrypto.sha256Hex(joinedRaw))
                        require(Json.encodeToString(NativeCrossProcessTakeReady.serializer(), ackReady).encodeToByteArray()
                            .contentEquals(files.readSignal(NativeRendezvousFiles.SignalStage.ACK_READY)))
                        gate()
                        // Actual concrete HTTPS ACK, then the narrow historical
                        // existing-key seal/open prerequisite, not a durable marker.
                        val beforeSeal = pendingDatabaseDigest()
                        val https = SessionPairDeliveryAckRemote(sessions, session, origin, provision.deployment, control.recipientFamily)
                        val singleAck = artifact is NativeOwnerPersistedReadWitness
                        // Preserve the original ephemeral three-fresh-proof
                        // idempotency regression. The persisted-owner fifth
                        // mode uses one live exchange directly into v4.
                        val priorAck = if (singleAck) null else {
                            val receipt = joinManager().acknowledgeAndVerifyHistoricalSeal(provision.room, provision.ownerDevice, provision.group,
                                pairStore(), https, artifact.receipt, clock)
                            require(pairCipher.existingSealCalls == 1 && pairCipher.ordinaryEncryptCalls == 3)
                            require(pendingDatabaseDigest() == beforeSeal)
                            receipt
                        }
                        // Before the observation the native state is still v3
                        // pending and existing-key recoverable.
                        require(joinManager().recoverDeliveryJoin(provision.room, provision.ownerDevice, provision.group, pairStore()) == pending)
                        gate()
                        fun nativeStateDigest(): String = SQLiteDatabase.openDatabase(pairStore().journalDatabaseFile.path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
                            db.rawQuery("SELECT sealed, phase, generation FROM pair_state WHERE id=1", null).use { cursor ->
                                require(cursor.moveToFirst() && cursor.getString(1) == "join-ack-pending" && cursor.getLong(2) == 1L)
                                val bytes = cursor.getBlob(0)
                                try { require(!cursor.moveToNext()); DeviceIdentityCrypto.sha256Hex(bytes) } finally { bytes.fill(0) }
                            }
                        }
                        val originalNative = nativeStateDigest()
                        // Fresh exact live ACK (same stable signature/receipt) is
                        // required even after the first real ACK was committed.
                        val observed = joinManager().acknowledgeAndObserveHistoricalReceipt(provision.room, provision.ownerDevice, provision.group,
                            pairStore(), https, artifact.receipt, clock)
                        val ack = priorAck ?: observed
                        val expectedSeals = if (singleAck) 1 else 2
                        require(observed == ack && pairCipher.existingSealCalls == expectedSeals && pairCipher.ordinaryEncryptCalls == 3)
                        require(ack.binding == artifact.binding && ack.manifestDigest == artifact.manifestSHA &&
                            ack.acknowledgedAtMicros >= artifact.receipt.publishedAtMicros && ack.expiresAtMicros == artifact.receipt.expiresAtMicros)
                        PairDeliveryManifest.digest(ack.ackDigest)
                        require(nativeStateDigest() == originalNative && pendingDatabaseDigest() != beforeSeal)
                        fun observationDigest(): String = SQLiteDatabase.openDatabase(pairStore().journalDatabaseFile.path, null, SQLiteDatabase.OPEN_READWRITE).use { db ->
                            db.setForeignKeyConstraintsEnabled(true)
                            db.execSQL("PRAGMA recursive_triggers = ON")
                            db.beginTransaction()
                            try {
                                PairStateJournalSchema.validateHistoricalAckObservation(db)
                                for (table in listOf("inbox","outbox")) db.rawQuery("SELECT 1 FROM main.$table LIMIT 1",null).use { require(!it.moveToFirst()) }
                                val fingerprint = db.rawQuery("SELECT deployment,family,sealed FROM main.pair_ack_observation WHERE id=1",null).use { cursor ->
                                    require(cursor.moveToFirst() && cursor.getString(0)==provision.deployment && cursor.getString(1)==control.recipientFamily)
                                    val bytes=cursor.getBlob(2)
                                    try { require(bytes.size==140 && !cursor.moveToNext());DeviceIdentityCrypto.sha256Hex(bytes) } finally { bytes.fill(0) }
                                }
                                for (sql in listOf("UPDATE pair_ack_observation SET family=family", "DELETE FROM pair_ack_observation",
                                    "INSERT OR REPLACE INTO pair_ack_observation SELECT * FROM pair_ack_observation", "UPDATE pair_state SET phase='active'",
                                    "INSERT INTO outbox SELECT 1, '00000000-0000-4000-8000-000000000001', generation, sealed_digest, sealed_digest, sealed FROM pair_state",
                                    "INSERT INTO inbox SELECT 1, '00000000-0000-4000-8000-000000000001', generation, sealed_digest, sealed_digest, sealed FROM pair_state")) {
                                    require(runCatching { db.execSQL(sql) }.isFailure)
                                }
                                db.setTransactionSuccessful()
                                fingerprint
                            } finally { db.endTransaction() }
                        }
                        val historicalDigest = observationDigest()
                        val historicalDb = pendingDatabaseDigest()
                        repeat(2) { require(joinManager().recoverHistoricalPending(provision.room, provision.ownerDevice, provision.group, pairStore(), https, clock) == pending) }
                        // A generic/mocked resolver must not use v4 or submit ACK.
                        val mock = object : PairDeliveryAckRemote {
                            override val serverOrigin = origin.toString()
                            override val expectedDeploymentId = provision.deployment
                            override suspend fun issueChallengeOnce(session: SessionState.SignedIn, fields: PairDeliveryAckFields): PairDeliveryAckChallenge = error("generic v4 challenge")
                            override suspend fun submitOnce(session: SessionState.SignedIn, submission: PairDeliveryAckSubmission, beforeSend: suspend () -> Unit): PairDeliveryAckReceipt = error("generic v4 submit")
                        }
                        try { joinManager().acknowledgeDelivery(provision.room, provision.ownerDevice, provision.group, pairStore(), mock, clock); fail("generic v4 accepted") }
                        catch (_: PairStateOwnerLockException) { }
                        val wrongFamily = SessionPairDeliveryAckRemote(sessions, session, origin, provision.deployment, provision.group)
                        try { joinManager().recoverHistoricalPending(provision.room, provision.ownerDevice, provision.group, pairStore(), wrongFamily, clock); fail("wrong historical family accepted") }
                        catch (_: PairStateOwnerLockException) { }
                        val wrongPublication = artifact.receipt.copy(manifestDigest = "ab".repeat(32))
                        try { joinManager().acknowledgeAndObserveHistoricalReceipt(provision.room, provision.ownerDevice, provision.group, pairStore(), https, wrongPublication, clock); fail("divergent receipt scope accepted") }
                        catch (_: TrustedPairJoinException) { }
                        require(pendingDatabaseDigest() == historicalDb && observationDigest() == historicalDigest && pairCipher.existingSealCalls == expectedSeals)
                        if (!singleAck) {
                            // Original exact semantic retry: no re-encryption.
                            val repeated = joinManager().acknowledgeAndObserveHistoricalReceipt(provision.room, provision.ownerDevice, provision.group,
                                pairStore(), https, artifact.receipt, clock)
                            require(repeated == observed)
                        }
                        require(pairCipher.existingSealCalls == expectedSeals && pairCipher.ordinaryEncryptCalls == 3)
                        require(pendingDatabaseDigest() == historicalDb && observationDigest() == historicalDigest && nativeStateDigest() == originalNative)
                        require(joinManager().recoverHistoricalPending(provision.room, provision.ownerDevice, provision.group, pairStore(), https, clock) == pending)
                        gate()
                        // Both synthetic existing-only fixture states are still
                        // available here, after the concrete ACK and recipient
                        // v4 observation, before either alias is destroyed.
                        val ownerSealedSHA = if (singleAck) {
                            val ownerDigest = checkNotNull(retainedOwner).observeAndReauthenticate(ack)
                            val persisted = artifact as NativeOwnerPersistedReadWitness
                            require(ownerDigest == persisted.done.sealedSHA)
                            gate()
                            require(joinManager().recoverHistoricalPending(provision.room, provision.ownerDevice, provision.group, pairStore(), https, clock) == pending)
                            require(pendingDatabaseDigest() == historicalDb && observationDigest() == historicalDigest && nativeStateDigest() == originalNative)
                            ownerDigest
                        } else {
                            require(retainedOwner == null)
                            null
                        }
                        // No physical/provider claim: synthetic key destruction
                        // must fail closed without provisioning or rewriting v4.
                        pairCipher.destroyKey()
                        try { joinManager().recoverHistoricalPending(provision.room, provision.ownerDevice, provision.group, pairStore(), https, clock); fail("missing alias recovered") }
                        catch (_: PairStateOwnerLockException) { }
                        require(!pairCipher.hasKey && pairCipher.ordinaryEncryptCalls == 3 && pendingDatabaseDigest() == historicalDb)
                        val acknowledged = NativeCrossProcessAckDone(if (singleAck) 3 else 1, provision.run, ack.ackDigest, ack.recipientSignature,
                            ack.acknowledgedAtMicros.toString(), ack.expiresAtMicros.toString(), ownerSealedSHA)
                        files.writeSignal(NativeRendezvousFiles.SignalStage.ACK_DONE, Json.encodeToString(NativeCrossProcessAckDone.serializer(), acknowledged).encodeToByteArray())
                    } finally {
                        ShadowSQLiteConnection.setDefaultJournalMode("MEMORY")
                        ShadowSQLiteConnection.setDefaultSyncMode("OFF")
                    }
                } finally { received.wipe() }
            } finally { issued.wire.fill(0) }
        } finally {
            // Synthetic test ciphers retain instrumentation copies; wipe them,
            // never export a seed or wrapping key, remove only owned fixture data.
            pairCipher.destroyKey()
            for (cipher in listOf(identityCipher, trustCipher, peerTrustCipher, wrappingCipher)) {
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
        pendingOnly: Boolean,
        persistedPublishOnly: Boolean,
        persistedReadOnly: Boolean,
        persistedAckOnly: Boolean,
        retainedOwner: RetainedOwnerAfterAck?,
    ): NativeOwnerStageResult {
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
        fun cleanupOwner() {
            for (cipher in listOf(identityCipher, ownTrustCipher, peerTrustCipher)) {
                cipher.encryptInputSnapshots.forEach { it.fill(0) }
                cipher.lastEncryptInput?.fill(0)
                cipher.lastDecryptOutput?.fill(0)
                cipher.destroyKey()
            }
            clients.deleteRecursively()
        }
        try {
            require((retainedOwner != null) == persistedAckOnly)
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
                if (pendingOnly || persistedPublishOnly || persistedReadOnly || persistedAckOnly) {
                    // Distinct fresh durable-owner modes. No second native
                    // creation from this consumed package and no generic
                    // artifact export. The old ephemeral full route below is
                    // never entered in any durable mode.
                    val scope = PairDeliveryManifestScope(taken.binding, provision.room, provision.group, account, deviceId,
                        provision.recipientUser, provision.recipientDevice, provision.ownerTrust.toLong(), provision.recipientTrust.toLong(),
                        taken.reference, taken.wireDigest)
                    val ownerContext = OwnerPendingContext(server, scope, provision.deployment, control.ownerFamily,
                        taken.boundAtMicros, taken.expiresAtMicros)
                    val pairCipher = SyntheticHistoricalReceiptCipher()
                    val journal = PairStateWrappingKeyStore(File(clients, "owner-wrapping"), File(clients, "owner-journal"),
                        server, account, deviceId, provision.recipientUser, provision.recipientDevice, provision.room, provision.group,
                        pairCipher, checkSession)
                    val lock = PairStateOwnerLock(journal)
                    ShadowSQLiteConnection.setDefaultJournalMode("DELETE")
                    ShadowSQLiteConnection.setDefaultSyncMode("FULL")
                    try {
                        gate()
                        PairStateDeliveryJournal.requireAbsent(journal.journalDatabaseFile)
                        val pending = lock.withJournalKeys { key, _, _ ->
                            identity.installFreshOwnerJournalCandidate(registered, ownAccepted, peerAccepted, tr,
                                provision.deployment, control.ownerFamily, ownerContext, taken.wire, journal, key, checkSession, clock)
                        }
                        gate()
                        // Fresh owner lock + existing keys, no native create,
                        // no artifact export, no local permission to send.
                        fun digestJournal(): String {
                            require(journal.journalDatabaseFile.length() in 1L..(2L * 1024 * 1024))
                            val bytes = journal.journalDatabaseFile.readBytes()
                            return try { DeviceIdentityCrypto.sha256Hex(bytes) } finally { bytes.fill(0) }
                        }
                        val before = digestJournal()
                        val reopened = lock.withExistingJournalKeys { key, _, _ ->
                            val current = PairStateOwnerJournal.readExisting(journal, ownerContext, ownAccepted, peerAccepted,
                                pending.manifestDigest, key, checkSession, clock)
                            try {
                                PairStateOwnerJournal.reserveFresh(journal, ownerContext, checkSession, clock)
                                fail("durable owner accepted a second reservation")
                            } catch (_: PairStateJournalRowsException) { }
                            current
                        }
                        gate()
                        require(reopened == pending && digestJournal() == before && pairCipher.ordinaryEncryptCalls == 3)
                        require(!files.signalPresent(NativeRendezvousFiles.SignalStage.PUBLISH_READY) &&
                            !files.signalPresent(NativeRendezvousFiles.SignalStage.PUBLISH_DONE))
                        val publicationRaw = Json.encodeToString(NativeCrossProcessDone.serializer(), published).encodeToByteArray()
                        val witness = NativeOwnerPendingDone(6, provision.run,
                            DeviceIdentityCrypto.sha256Hex(publicationRaw), taken.binding,
                            pending.manifestDigest, pending.sealedDigest, taken.boundAtMicros.toString(),
                            taken.expiresAtMicros.toString(), 1, 1)
                        if (pendingOnly) return NativeOwnerPendingWitness(witness)

                        // Go independently confirms the exact bound row and
                        // single consumed TAKE, before acknowledging this
                        // nonsecret local witness. This file is NOT authority.
                        val pendingRaw = Json.encodeToString(NativeOwnerPendingDone.serializer(), witness).encodeToByteArray()
                        val pendingSHA = DeviceIdentityCrypto.sha256Hex(pendingRaw)
                        files.writeSignal(NativeRendezvousFiles.SignalStage.OWNER_PENDING, pendingRaw)
                        withTimeout(5_000) {
                            while (!files.signalPresent(NativeRendezvousFiles.SignalStage.PUBLISH_READY)) delay(20)
                        }
                        val readyRaw = files.readSignal(NativeRendezvousFiles.SignalStage.PUBLISH_READY)
                        val ready = NativeCrossProcessTakeReady(1, published.run, pendingSHA)
                        require(Json.encodeToString(NativeCrossProcessTakeReady.serializer(), ready).encodeToByteArray().contentEquals(readyRaw))
                        gate()
                        require(taken.expiresAtMicros > clock())
                        // One fresh challenge, native existing-only transcript,
                        // current registered identity signature outside locks,
                        // then independently authenticated one-use body.
                        val publicationChallenge = transport.publishChallenge(scope, pending.manifestDigest, ::gate)
                        gate()
                        val projection = lock.withExistingJournalKeys { key, _, _ ->
                            PairStateOwnerJournal.prepareExistingPublishTranscript(journal, ownerContext, ownAccepted, peerAccepted,
                                pending, origin, provision.deployment, control.ownerFamily, publicationChallenge, key, checkSession, clock)
                        }
                        gate()
                        require(projection.pending == pending && projection.transcript.manifestDigest == pending.manifestDigest)
                        val signatures = identity.signDeliveryPublish(registered, projection.transcript, checkSession, clock)
                        try {
                            gate()
                            val body = PairStateOwnerJournal.prepareExistingSignedPublishBody(journal, ownerContext, ownAccepted,
                                peerAccepted, pending, origin, provision.deployment, control.ownerFamily, publicationChallenge,
                                projection, registered, signatures, checkSession, clock)
                            try {
                                gate()
                                // Test-only one explicit attempt; uncertain
                                // result abandons this run. v5 has no durable
                                // retry/attempt marker. No locks remain held.
                                val receipt = transport.publishPersisted(body, clock, ::gate)
                                gate()
                                val after = lock.withExistingJournalKeys { key, _, _ ->
                                    PairStateOwnerJournal.readExisting(journal, ownerContext, ownAccepted, peerAccepted,
                                        pending.manifestDigest, key, checkSession, clock)
                                }
                                gate()
                                require(after == pending && digestJournal() == before && pairCipher.ordinaryEncryptCalls == 3)
                                require(!files.signalPresent(NativeRendezvousFiles.SignalStage.ACK_READY) &&
                                    !files.signalPresent(NativeRendezvousFiles.SignalStage.ACK_DONE))
                                val done = NativeCrossProcessPublishDone(1, published.run, receipt.binding, receipt.manifestDigest,
                                    signatures.stable.toHexString(), receipt.publishedAtMicros.toString(), receipt.expiresAtMicros.toString())
                                val doneRaw = Json.encodeToString(NativeCrossProcessPublishDone.serializer(), done).encodeToByteArray()
                                files.writeSignal(NativeRendezvousFiles.SignalStage.PUBLISH_DONE, doneRaw)
                                val ownerDone = NativeOwnerPersistedPublishDone(7, provision.run,
                                    pendingSHA, DeviceIdentityCrypto.sha256Hex(doneRaw), after.sealedDigest)
                                if (persistedAckOnly) {
                                    // Transfer fixture cleanup to the outer
                                    // recipient-bound test scope, not production
                                    // journal ownership. All native/DB locks,
                                    // network body and signatures are released
                                    // by the existing enclosing finally blocks.
                                    checkNotNull(retainedOwner).retain(observeAfterAck = { ack ->
                                        suspend fun reauthenticate(): OwnerPublishPending {
                                            gate()
                                            val verified = PairStateOwnerLock(journal).withExistingJournalKeys { key, _, _ ->
                                                PairStateOwnerJournal.readExisting(journal, ownerContext, ownAccepted, peerAccepted,
                                                    pending.manifestDigest, key, checkSession, clock)
                                            }
                                            gate()
                                            require(verified == pending && digestJournal() == before &&
                                                pairCipher.ordinaryEncryptCalls == 3 && pairCipher.existingSealCalls == 0)
                                            return verified
                                        }
                                        val original = reauthenticate()
                                        // Actual owner HTTPS status, independent of the recipient's receipt/marker.
                                        // No owner lock remains held; B1 independently verifies the current captured
                                        // identity, accepted trust, family/deployment and recipient stable signature.
                                        val status = SessionPairDeliveryOwnerManifestStatusRemote(sessions, session, origin,
                                            provision.deployment, control.ownerFamily).observeOnce(scope, receipt,
                                            identity, registered, ownTrust, peerTrust, clock)
                                        require(status.phase == PairManifestObservationPhase.ACKNOWLEDGED && status.ack == ack)
                                        gate()
                                        val verified = reauthenticate()
                                        require(verified == original)
                                        verified.sealedDigest
                                    }, cleanup = {
                                        try { pairCipher.destroyKey() } finally { cleanupOwner() }
                                    })
                                }
                                if (persistedReadOnly || persistedAckOnly) return NativeOwnerPersistedReadWitness(ownerDone, persistedAckOnly, receipt.binding,
                                    receipt.manifestDigest, receipt, signatures.stable.toHexString())
                                return NativeOwnerPersistedPublishWitness(ownerDone)
                            } finally { body.close() }
                        } finally { signatures.wipe() }
                    } finally {
                        if (retainedOwner?.retained != true) pairCipher.destroyKey()
                        ShadowSQLiteConnection.setDefaultJournalMode("MEMORY")
                        ShadowSQLiteConnection.setDefaultSyncMode("OFF")
                    }
                }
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
                            return NativeOwnerArtifactWitness(taken.binding, artifactSHA, manifestSHA, receipt, signatures.stable.toHexString())
                        } finally { signatures.wipe() }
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
            if (retainedOwner?.retained != true) cleanupOwner()
        }
    }

    @Test fun actualFixturePublicProposalAndBothHttpsRefreshFamilies() = runBlocking {
        assumeTrue("explicit cross-process synthetic fixture required", System.getenv("VAULT_NATIVE_PAIR_RENDEZVOUS_REQUIRED") == "1")
        val pendingMode = System.getenv("VAULT_NATIVE_PAIR_OWNER_PENDING_ONLY") ?: ""
        val publishMode = System.getenv("VAULT_NATIVE_PAIR_OWNER_PERSISTED_PUBLISH_ONLY") ?: ""
        val readMode = System.getenv("VAULT_NATIVE_PAIR_PERSISTED_RECIPIENT_READ_ONLY") ?: ""
        val ackMode = System.getenv("VAULT_NATIVE_PAIR_PERSISTED_RECIPIENT_ACK_ONLY") ?: ""
        val modes = listOf(pendingMode, publishMode, readMode, ackMode)
        require(modes.all { it.isEmpty() || it == "1" } && modes.count { it == "1" } <= 1)
        val pendingOnly = pendingMode == "1"
        val persistedPublishOnly = publishMode == "1"
        val persistedReadOnly = readMode == "1"
        val persistedAckOnly = ackMode == "1"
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
                val retainedOwner = if (persistedAckOnly) RetainedOwnerAfterAck() else null
                try {
                    publishRecipientPackage(root.toFile(), provision, recipient, recipientSeed, ready.provisionSHA, control, client, files, retainedOwner) { publication ->
                        val publicationRaw = Json.encodeToString(NativeCrossProcessDone.serializer(), publication).encodeToByteArray()
                        val publicationSHA = DeviceIdentityCrypto.sha256Hex(publicationRaw)
                        files.writeSignal(NativeRendezvousFiles.SignalStage.PUBLISHED, publicationRaw)
                        withTimeout(5_000) { while (!files.signalPresent(NativeRendezvousFiles.SignalStage.TAKE_READY)) delay(20) }
                        val takeReadyRaw = files.readSignal(NativeRendezvousFiles.SignalStage.TAKE_READY)
                        val takeReady = NativeCrossProcessTakeReady(1, run, publicationSHA)
                        require(Json.encodeToString(NativeCrossProcessTakeReady.serializer(), takeReady).encodeToByteArray().contentEquals(takeReadyRaw))
                        takeRecipientPackage(root.toFile(), provision, control, owner, client, ownerSeed, publication, files, pendingOnly, persistedPublishOnly, persistedReadOnly, persistedAckOnly, retainedOwner)
                    }
                } finally { retainedOwner?.close() }
                // Pending-join checkpoint and ACK receipt are emitted only
                // inside the retained recipient fixture before its cleanup.
            } finally {
                client.connectionPool.evictAll()
                client.dispatcher.executorService.shutdown()
            }
        } finally { ownerSeed.fill(0); recipientSeed.fill(0) }
    }
}
