package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.LinkOption
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody
import okio.BufferedSink
import uniffi.vault_e2ee.PairJournalOwnerCandidate
import uniffi.vault_e2ee.PairJournalOwnerDelivery
import uniffi.vault_e2ee.PairSessionException
import uniffi.vault_e2ee.authenticateRoomBoundPairJournalOwner

/**
 * Exact owner-side local projection, supplied by a future concrete verified
 * TAKE caller. This is not a remote receipt or local consumed KeyPackage
 * claim. The immutable public fields are independently matched on recovery.
 */
internal data class OwnerPendingContext(
    val server: String,
    val scope: PairDeliveryManifestScope,
    val deployment: String,
    val family: String,
    val boundAtMicros: Long,
    val expiresAtMicros: Long,
) {
    internal fun requireCurrentScope(store: PairStateWrappingKeyStore, nowMicros: Long) {
        DeviceIdentityCrypto.requireCanonicalServer(server)
        store.requireScope(server, scope.ownerUserId, scope.ownerDeviceId, scope.recipientUserId,
            scope.recipientDeviceId, scope.roomId, scope.groupId)
        if (!DeviceIdentityCrypto.isCanonicalUuid(deployment) || !DeviceIdentityCrypto.isCanonicalUuid(family) ||
            scope.ownerTrust <= 0L || scope.recipientTrust <= 0L || boundAtMicros <= 0L ||
            boundAtMicros > nowMicros || expiresAtMicros <= nowMicros || expiresAtMicros <= boundAtMicros ||
            expiresAtMicros - boundAtMicros > 86_400_000_000L
        ) throw PairStateJournalRowsException()
        PairDeliveryManifest.digest(scope.binding)
        PairDeliveryManifest.digest(scope.reference)
        PairDeliveryManifest.digest(scope.keyPackageWireDigest)
    }

    /** Fixed protected scope; native also binds the exact role/delivery/manifest.
     * Times are original verified TAKE values, not current server authority. */
    internal fun nativeBaseScope(store: PairStateWrappingKeyStore): ByteArray {
        requireCurrentScope(store, boundAtMicros)
        return DeviceIdentityCrypto.sha256Hex(
            "vault-chat/e2ee/pair-owner-protected-scope/v2".encodeToByteArray() + byteArrayOf(0) +
                PairDeliveryManifest.digest(store.journalScopeDigest) + deployment.replace("-", "").hexToByteArray() +
                family.replace("-", "").hexToByteArray() +
                ByteBuffer.allocate(16).putLong(boundAtMicros).putLong(expiresAtMicros).array(),
        ).hexToByteArray()
    }

    internal fun nativeDelivery() = PairJournalOwnerDelivery(
        scope.binding, scope.roomId, scope.groupId, scope.ownerUserId, scope.ownerDeviceId,
        scope.recipientUserId, scope.recipientDeviceId, scope.ownerTrust.toULong(), scope.recipientTrust.toULong(),
        scope.reference, scope.keyPackageWireDigest,
    )
}

/** Local pending metadata only: no sealed state, artifacts, session, receipt or data-plane permission. */
internal data class OwnerPublishPending(val manifestDigest: String, val sealedDigest: String)

/** Authenticated pending metadata plus canonical proof transcript only. No
 * stored bytes, session, signature, request body, receipt or admission. */
internal data class OwnerPendingPublishProjection(
    val pending: OwnerPublishPending,
    val transcript: PairDeliveryPublishTranscript,
)

/**
 * Only the bounded signed PUBLISH HTTP body may leave the owner journal.
 * The raw artifact arrays and keys are inaccessible. Ownership is explicit:
 * write consumes this body before any bytes go to the sink; close discards
 * an unused body. Never use as a durable retry or recovery record. There is
 * no production transport/caller and v5 has no persisted attempt marker.
 */
internal sealed class OwnerPendingPublishBody : RequestBody(), Closeable {
    abstract val pending: OwnerPublishPending
    abstract val transcript: PairDeliveryPublishTranscript
}

private class BoundedOwnerPendingPublishBody(
    override val pending: OwnerPublishPending,
    override val transcript: PairDeliveryPublishTranscript,
    bytes: ByteArray,
    private val size: Int,
) : OwnerPendingPublishBody() {
    private val encoded = AtomicReference<ByteArray?>(bytes)
    override fun contentType(): MediaType = "application/json".toMediaType()
    override fun contentLength(): Long = size.toLong()
    override fun isOneShot(): Boolean = true

    override fun writeTo(sink: BufferedSink) {
        val payload = encoded.getAndSet(null) ?: throw IOException("owner publication body unavailable")
        try {
            sink.write(payload, 0, size)
        } finally { payload.fill(0) }
    }

    override fun close() { encoded.getAndSet(null)?.fill(0) }
}

/**
 * Fresh owner-only journal prerequisite. Existing primitives require caller-held
 * exact pair owner lock and scoped keys; the signed body producer acquires its
 * own existing-only lock. Recovery requires existing-only
 * key loading. No generic candidate export, PUBLISH or admission. A future
 * concrete identity/TAKE coordinator will reserve before creating exactly
 * one fresh native owner candidate. This layer never supplies a candidate.
 */
internal object PairStateOwnerJournal {
    private const val MAX_SEALED = 1024 * 1024
    private const val MAX_COMMIT = 128 * 1024
    private const val MAX_WELCOME = 64 * 1024
    private const val MAX_TREE = 128 * 1024
    private const val MAX_PUBLISH_HTTP = 448 * 1024
    private fun reject(): Nothing = throw PairStateJournalRowsException()

    /** Opaque one-attempt reservation. Never infer rollback from an exception.
     * A partial file remains burned and cannot be reopened as a new candidate. */
    internal class Reservation private constructor(private val file: File, private val context: OwnerPendingContext) {
        private val consumed = AtomicBoolean(false)
        internal fun consume(expected: File, projection: OwnerPendingContext) {
            if (!consumed.compareAndSet(false, true) || file != expected || context != projection) PairStateOwnerJournal.reject()
        }

        companion object {
            internal fun create(file: File, context: OwnerPendingContext): Reservation {
                PairStateDeliveryJournal.requireAbsent(file)
                if (!file.createNewFile()) PairStateOwnerJournal.reject()
                PairStateOwnerJournal.requireCleanExisting(file)
                return Reservation(file, context)
            }
        }
    }

    /** Only after fresh scoped key access and before any native create. */
    internal fun reserveFresh(
        store: PairStateWrappingKeyStore,
        context: OwnerPendingContext,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): Reservation {
        gate(store, context, checkSession, nowMicros)
        return Reservation.create(store.journalDatabaseFile, context)
    }

    private fun requireCleanExisting(file: File) {
        requireExistingJournalFile(file)
        for (suffix in listOf("-wal", "-shm", "-journal")) {
            if (Files.exists(File(file.path + suffix).toPath(), LinkOption.NOFOLLOW_LINKS)) reject()
        }
    }

    private fun gate(
        store: PairStateWrappingKeyStore,
        context: OwnerPendingContext,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ) {
        checkSession()
        store.requireActiveSession()
        context.requireCurrentScope(store, nowMicros())
    }

    private class Parts(val sealed: ByteArray, val commit: ByteArray, val welcome: ByteArray, val tree: ByteArray) {
        fun wipe() { sealed.fill(0); commit.fill(0); welcome.fill(0); tree.fill(0) }
    }

    // If Cursor.getBlob itself fails after an earlier allocation, wipe every
    // partially extracted array before propagating the original failure.
    private fun readParts(cursor: Cursor): Parts {
        val blobs = arrayOfNulls<ByteArray>(4)
        try {
            for (index in blobs.indices) blobs[index] = cursor.getBlob(index + 1)
            return Parts(blobs[0] ?: reject(), blobs[1] ?: reject(), blobs[2] ?: reject(), blobs[3] ?: reject())
        } catch (e: Throwable) {
            blobs.forEach { it?.fill(0) }
            throw e
        }
    }

    private fun requireBounds(sealed: ByteArray, commit: ByteArray, welcome: ByteArray, tree: ByteArray) {
        if (sealed.size !in 1..MAX_SEALED || commit.size !in 1..MAX_COMMIT ||
            welcome.size !in 1..MAX_WELCOME || tree.size !in 1..MAX_TREE
        ) reject()
    }

    /** No local receipt unlock. Exact native authentication on *readback*,
     * within the same transaction, before commit; arrays never escape. */
    private fun authenticate(
        store: PairStateWrappingKeyStore,
        context: OwnerPendingContext,
        own: DeviceTrustAccepted,
        peer: DeviceTrustAccepted,
        expectedManifest: String,
        expectedSealedDigest: String,
        stateKey: ByteArray,
        parts: Parts,
    ): OwnerPublishPending {
        requireBounds(parts.sealed, parts.commit, parts.welcome, parts.tree)
        if (stateKey.size != 32 || stateKey.all { it == 0.toByte() } ||
            own.version != context.scope.ownerTrust.toULong() || peer.version != context.scope.recipientTrust.toULong()
        ) reject()
        PairDeliveryManifest.digest(expectedManifest)
        PairDeliveryManifest.digest(expectedSealedDigest)
        PairDeliveryManifest.activeDeviceKey(own, context.scope.ownerUserId, context.scope.ownerDeviceId)
        PairDeliveryManifest.activeDeviceKey(peer, context.scope.recipientUserId, context.scope.recipientDeviceId)
        val manifest = DeviceIdentityCrypto.sha256Hex(PairDeliveryManifest.statement(
            context.scope, parts.commit, parts.welcome, parts.tree))
        val sealedDigest = DeviceIdentityCrypto.sha256Hex(parts.sealed)
        if (manifest != expectedManifest || sealedDigest != expectedSealedDigest) reject()
        val nativeScope = context.nativeBaseScope(store)
        try {
            val check = try {
                authenticateRoomBoundPairJournalOwner(own.stateJson, peer.stateJson, context.nativeDelivery(),
                    manifest, parts.sealed, stateKey, nativeScope)
            } catch (_: PairSessionException) { reject() }
            if (check != sealedDigest) reject()
        } finally { nativeScope.fill(0) }
        return OwnerPublishPending(manifest, sealedDigest)
    }

    @Suppress("LongParameterList")
    internal fun installReserved(
        reservation: Reservation,
        store: PairStateWrappingKeyStore,
        context: OwnerPendingContext,
        own: DeviceTrustAccepted,
        peer: DeviceTrustAccepted,
        stateKey: ByteArray,
        candidate: PairJournalOwnerCandidate,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): OwnerPublishPending {
        val file = store.journalDatabaseFile
        reservation.consume(file, context)
        gate(store, context, checkSession, nowMicros)
        requireCleanExisting(file)
        if (file.length() != 0L || candidate.epoch != PairDeliveryManifest.INITIAL_EPOCH || candidate.generation != 1uL) reject()
        requireBounds(candidate.sealed, candidate.commit, candidate.welcome, candidate.ratchetTree)
        val expectedManifest = candidate.manifestDigest
        PairDeliveryManifest.digest(expectedManifest)
        val parts = Parts(candidate.sealed.copyOf(), candidate.commit.copyOf(), candidate.welcome.copyOf(), candidate.ratchetTree.copyOf())
        try {
            val sealedDigest = DeviceIdentityCrypto.sha256Hex(parts.sealed)
            val installed = PairStateDeliveryJournal.openExisting(file).use { db ->
                db.beginTransaction()
                try {
                    PairStateJournalSchema.createOwnerPublishPending(db)
                    db.compileStatement(
                        "INSERT INTO pair_state (id, scope_digest, generation, epoch, phase, deployment, family, bound_at, expires_at, " +
                            "delivery_binding, remote_ref, remote_wire_digest, owner_trust_version, recipient_trust_version, " +
                            "manifest_digest, sealed_digest, sealed, commit_wire, welcome_wire, tree_wire) " +
                            "VALUES (1, ?, 1, 1, 'owner-publish-pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ).use { stmt ->
                        stmt.bindString(1, store.journalScopeDigest)
                        stmt.bindString(2, context.deployment)
                        stmt.bindString(3, context.family)
                        stmt.bindLong(4, context.boundAtMicros)
                        stmt.bindLong(5, context.expiresAtMicros)
                        stmt.bindString(6, context.scope.binding)
                        stmt.bindString(7, context.scope.reference)
                        stmt.bindString(8, context.scope.keyPackageWireDigest)
                        stmt.bindLong(9, context.scope.ownerTrust)
                        stmt.bindLong(10, context.scope.recipientTrust)
                        stmt.bindString(11, expectedManifest)
                        stmt.bindString(12, sealedDigest)
                        stmt.bindBlob(13, parts.sealed)
                        stmt.bindBlob(14, parts.commit)
                        stmt.bindBlob(15, parts.welcome)
                        stmt.bindBlob(16, parts.tree)
                        if (stmt.executeInsert() != 1L) reject()
                    }
                    val read = readInTransaction(db, store, context, own, peer, expectedManifest, stateKey, parts).pending
                    if (read.sealedDigest != sealedDigest) reject()
                    gate(store, context, checkSession, nowMicros)
                    db.setTransactionSuccessful()
                    read
                } finally { db.endTransaction() }
            }
            // Postcommit loss is uncertain; preserve file and never retry.
            requireCleanExisting(file)
            gate(store, context, checkSession, nowMicros)
            return installed
        } finally { parts.wipe() }
    }

    /** Existing-only caller must provide current accepted trust and exact known
     * independent owner context/manifest; no current server authority or artifacts. */
    @Suppress("LongParameterList")
    internal fun readExisting(
        store: PairStateWrappingKeyStore,
        context: OwnerPendingContext,
        own: DeviceTrustAccepted,
        peer: DeviceTrustAccepted,
        expectedManifest: String,
        stateKey: ByteArray,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): OwnerPublishPending = readExistingProjection(
        store, context, own, peer, expectedManifest, stateKey, checkSession, nowMicros, null,
    ).pending

    private class PublishProjection(
        val expected: OwnerPublishPending,
        val origin: ServerAddress,
        val deployment: String,
        val family: String,
        val challenge: PairDeliveryPublishChallenge,
        val nowMicros: () -> Long,
        val signed: SignedPublication? = null,
    )

    /** Holds the one prospective body until the SQLite transaction, cursor,
     * owner lock, and final session/time gates have all returned successfully. */
    private class SignedPublication(
        val prior: OwnerPendingPublishProjection,
        val identity: DeviceIdentityMetadata,
        signatures: PairDeliveryPublishSignatures,
    ) : Closeable {
        private val outer = signatures.outer.copyOf()
        private val stable = try { signatures.stable.copyOf() } catch (e: Throwable) {
            outer.fill(0)
            throw e
        }
        private var body: OwnerPendingPublishBody? = null

        fun prepare(
            verified: OwnerPublishPending,
            transcript: PairDeliveryPublishTranscript,
            own: DeviceTrustAccepted,
            parts: Parts,
        ) {
            if (body != null || verified != prior.pending) PairStateOwnerJournal.reject()
            val old = prior.transcript
            if (old.scope != transcript.scope || old.provisionedOrigin != transcript.provisionedOrigin ||
                old.boundExpiresAtMicros != transcript.boundExpiresAtMicros || old.challenge != transcript.challenge ||
                old.manifestDigest != transcript.manifestDigest
            ) PairStateOwnerJournal.reject()
            val scope = transcript.scope
            if (identity.state != DeviceIdentityState.REGISTERED || identity.server != transcript.provisionedOrigin ||
                identity.userId != scope.ownerUserId || identity.deviceId != scope.ownerDeviceId
            ) PairStateOwnerJournal.reject()
            val temporary = arrayOfNulls<ByteArray>(6)
            try {
                val ownerKey = PairDeliveryManifest.activeDeviceKey(own, scope.ownerUserId, scope.ownerDeviceId).also { temporary[0] = it }
                val registeredKey = identity.publicKey.also { temporary[1] = it }
                val stableStatement = transcript.stableStatement().also { temporary[2] = it }
                val outerStatement = transcript.outerStatement().also { temporary[3] = it }
                val oldStable = old.stableStatement().also { temporary[4] = it }
                val oldOuter = old.outerStatement().also { temporary[5] = it }
                if (!ownerKey.contentEquals(registeredKey) || !stableStatement.contentEquals(oldStable) ||
                    !outerStatement.contentEquals(oldOuter) ||
                    !DeviceIdentityCrypto.verifyMessage(ownerKey, stableStatement, stable) ||
                    !DeviceIdentityCrypto.verifyMessage(ownerKey, outerStatement, outer)
                ) PairStateOwnerJournal.reject()
                body = PairStateOwnerJournal.encodeSignedPublishBody(verified, transcript, outer, stable, parts)
            } finally {
                temporary.forEach { it?.fill(0) }
            }
        }

        fun release(): OwnerPendingPublishBody {
            val result = body ?: PairStateOwnerJournal.reject()
            body = null
            return result
        }
        override fun close() {
            outer.fill(0); stable.fill(0)
            body?.close()
            body = null
        }
    }

    /** Fixed typed JSON schema, canonical validated public UUIDs/decimal
     * fields, no artifact String/base64 String copies. All owned temporary
     * encoded bytes and the bounded single-use buffer have a wipe path.
     * Transport/sink buffers are not claimed to be zeroized here.
     */
    private fun encodeSignedPublishBody(
        pending: OwnerPublishPending,
        transcript: PairDeliveryPublishTranscript,
        outer: ByteArray,
        stable: ByteArray,
        parts: Parts,
    ): OwnerPendingPublishBody {
        transcript.requireExactArtifacts(parts.commit, parts.welcome, parts.tree)
        val buffer = ByteArray(MAX_PUBLISH_HTTP)
        var size = 0
        var completed = false
        fun ascii(value: String) {
            if (value.length > buffer.size - size) reject()
            for (char in value) {
                if (char.code > 127) reject()
                buffer[size++] = char.code.toByte()
            }
        }
        fun b64(value: ByteArray) {
            val encoded = Base64.getEncoder().encode(value)
            try {
                if (encoded.size > buffer.size - size) reject()
                encoded.copyInto(buffer, size)
                size += encoded.size
            } finally { encoded.fill(0) }
        }
        fun hex(value: String) {
            val decoded = PairDeliveryManifest.digest(value)
            try { b64(decoded) } finally { decoded.fill(0) }
        }
        try {
            val scope = transcript.scope
            ascii("{\"room_id\":\"${scope.roomId}\",\"fields\":{\"fields\":{\"group_id\":\"${scope.groupId}\",\"owner_device_id\":\"${scope.ownerDeviceId}\",\"recipient_device_id\":\"${scope.recipientDeviceId}\",\"owner_trust\":\"${scope.ownerTrust}\",\"recipient_trust\":\"${scope.recipientTrust}\"},\"binding\":\"")
            hex(scope.binding)
            ascii("\",\"reference\":\"")
            hex(scope.reference)
            ascii("\",\"manifest\":\"")
            hex(transcript.manifestDigest)
            ascii("\"},\"nonce\":\"")
            hex(transcript.challenge.nonce)
            ascii("\",\"signature\":\"")
            b64(outer)
            ascii("\",\"artifacts\":{\"commit\":\"")
            b64(parts.commit)
            ascii("\",\"welcome\":\"")
            b64(parts.welcome)
            ascii("\",\"tree\":\"")
            b64(parts.tree)
            ascii("\",\"owner_signature\":\"")
            b64(stable)
            ascii("\"}}")
            val body = BoundedOwnerPendingPublishBody(pending, transcript, buffer, size)
            completed = true
            return body
        } finally { if (!completed) buffer.fill(0) }
    }
    private class VerifiedRead(
        val pending: OwnerPublishPending,
        val transcript: PairDeliveryPublishTranscript? = null,
    )

    /**
     * Caller holds the exact pair owner lock and temporary existing-only key.
     * The prior digests and deployment/family/origin are independently captured
     * from the verified TAKE/pending installation, not read from SQLite or the
     * challenge. Network challenge acquisition and current trust/session checks
     * belong outside the lock. The only projection is a manifest proof
     * transcript computed from the same bounded authenticated stored artifacts.
     * This does not sign, publish, expose wire or seal an acceptance phase.
     */
    @Suppress("LongParameterList")
    internal fun prepareExistingPublishTranscript(
        store: PairStateWrappingKeyStore,
        context: OwnerPendingContext,
        own: DeviceTrustAccepted,
        peer: DeviceTrustAccepted,
        expected: OwnerPublishPending,
        origin: ServerAddress,
        deployment: String,
        family: String,
        challenge: PairDeliveryPublishChallenge,
        stateKey: ByteArray,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): OwnerPendingPublishProjection {
        gate(store, context, checkSession, nowMicros)
        if (!origin.url.isHttps || origin.toString() != context.server ||
            deployment != context.deployment || family != context.family
        ) reject()
        PairDeliveryManifest.digest(expected.manifestDigest)
        PairDeliveryManifest.digest(expected.sealedDigest)
        val read = readExistingProjection(store, context, own, peer, expected.manifestDigest, stateKey,
            checkSession, nowMicros, PublishProjection(expected, origin, deployment, family, challenge, nowMicros))
        val transcript = read.transcript ?: reject()
        gate(store, context, checkSession, nowMicros)
        transcript.requireFresh(nowMicros())
        return OwnerPendingPublishProjection(read.pending, transcript)
    }

    /**
     * Operation-specific second existing-only authentication after the current
     * registered identity has signed the first projection outside the owner
     * lock. The independently supplied prior digests and fresh challenge
     * must still match. No signing/network/suspension inside SQLite. The
     * caller independently rechecks current registered identity and accepted
     * trust snapshots before/after this operation and immediately before any
     * future send. This test prerequisite does NOT record a durable attempt.
     */
    @Suppress("LongParameterList")
    internal suspend fun prepareExistingSignedPublishBody(
        store: PairStateWrappingKeyStore,
        context: OwnerPendingContext,
        own: DeviceTrustAccepted,
        peer: DeviceTrustAccepted,
        expected: OwnerPublishPending,
        origin: ServerAddress,
        deployment: String,
        family: String,
        challenge: PairDeliveryPublishChallenge,
        prior: OwnerPendingPublishProjection,
        registered: DeviceIdentityMetadata,
        signatures: PairDeliveryPublishSignatures,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): OwnerPendingPublishBody {
        currentCoroutineContext().ensureActive()
        gate(store, context, checkSession, nowMicros)
        if (!origin.url.isHttps || origin.toString() != context.server ||
            deployment != context.deployment || family != context.family || prior.pending != expected ||
            signatures.outer.size != 64 || signatures.stable.size != 64
        ) reject()
        PairDeliveryManifest.digest(expected.manifestDigest)
        PairDeliveryManifest.digest(expected.sealedDigest)
        val signed = SignedPublication(prior, registered, signatures)
        try {
            val transcript = PairStateOwnerLock(store).withExistingJournalKeys { stateKey, _, _ ->
                val read = readExistingProjection(store, context, own, peer, expected.manifestDigest, stateKey,
                    checkSession, nowMicros, PublishProjection(expected, origin, deployment, family, challenge, nowMicros, signed))
                val current = read.transcript ?: reject()
                gate(store, context, checkSession, nowMicros)
                current.requireFresh(nowMicros())
                current
            }
            gate(store, context, checkSession, nowMicros)
            transcript.requireFresh(nowMicros())
            currentCoroutineContext().ensureActive()
            return signed.release()
        } finally { signed.close() }
    }

    private fun readExistingProjection(
        store: PairStateWrappingKeyStore,
        context: OwnerPendingContext,
        own: DeviceTrustAccepted,
        peer: DeviceTrustAccepted,
        expectedManifest: String,
        stateKey: ByteArray,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
        publication: PublishProjection?,
    ): VerifiedRead {
        gate(store, context, checkSession, nowMicros)
        requireCleanExisting(store.journalDatabaseFile)
        val result = PairStateDeliveryJournal.openExisting(store.journalDatabaseFile).use { db ->
            db.beginTransaction()
            try {
                val read = readInTransaction(db, store, context, own, peer, expectedManifest, stateKey,
                    publication = publication)
                gate(store, context, checkSession, nowMicros)
                db.setTransactionSuccessful()
                read
            } finally { db.endTransaction() }
        }
        requireCleanExisting(store.journalDatabaseFile)
        gate(store, context, checkSession, nowMicros)
        return result
    }

    private fun readInTransaction(
        db: SQLiteDatabase,
        store: PairStateWrappingKeyStore,
        context: OwnerPendingContext,
        own: DeviceTrustAccepted,
        peer: DeviceTrustAccepted,
        expectedManifest: String,
        stateKey: ByteArray,
        expectedParts: Parts? = null,
        publication: PublishProjection? = null,
    ): VerifiedRead {
        PairStateJournalSchema.validateOwnerPublishPending(db)
        for (table in listOf("inbox", "outbox")) {
            db.rawQuery("SELECT 1 FROM main.$table LIMIT 1", null).use { if (it.moveToFirst()) reject() }
        }
        fun blob(column: String, max: Int) =
            "CASE WHEN typeof($column) = 'blob' AND length($column) BETWEEN 1 AND $max THEN $column END"
        return db.rawQuery(
            "SELECT CASE WHEN length(CAST(sealed_digest AS BLOB)) = 64 THEN sealed_digest END, " +
                "${blob("sealed", MAX_SEALED)}, ${blob("commit_wire", MAX_COMMIT)}, " +
                "${blob("welcome_wire", MAX_WELCOME)}, ${blob("tree_wire", MAX_TREE)} " +
                "FROM main.pair_state WHERE id = 1 AND scope_digest = ? AND generation = 1 AND epoch = 1 AND phase = 'owner-publish-pending' " +
                "AND deployment = ? AND family = ? AND bound_at = ? AND expires_at = ? AND delivery_binding = ? " +
                "AND remote_ref = ? AND remote_wire_digest = ? AND owner_trust_version = ? AND recipient_trust_version = ? " +
                "AND manifest_digest = ? AND NOT EXISTS (SELECT 1 FROM main.pair_state WHERE id IS NOT 1) LIMIT 2",
            arrayOf(store.journalScopeDigest, context.deployment, context.family, context.boundAtMicros.toString(),
                context.expiresAtMicros.toString(), context.scope.binding, context.scope.reference, context.scope.keyPackageWireDigest,
                context.scope.ownerTrust.toString(), context.scope.recipientTrust.toString(), expectedManifest),
        ).use { cursor ->
            if (!cursor.moveToFirst() || cursor.getType(0) != Cursor.FIELD_TYPE_STRING ||
                (1..4).any { cursor.getType(it) != Cursor.FIELD_TYPE_BLOB }
            ) reject()
            val parts = readParts(cursor)
            try {
                val sealedDigest = cursor.getString(0) ?: reject()
                if (cursor.moveToNext()) reject()
                if (expectedParts != null && (!parts.sealed.contentEquals(expectedParts.sealed) ||
                        !parts.commit.contentEquals(expectedParts.commit) || !parts.welcome.contentEquals(expectedParts.welcome) ||
                        !parts.tree.contentEquals(expectedParts.tree))
                ) reject()
                val verified = authenticate(store, context, own, peer, expectedManifest, sealedDigest, stateKey, parts)
                if (publication == null) {
                    VerifiedRead(verified)
                } else {
                    if (verified != publication.expected) reject()
                    val transcript = PairDeliveryPublishTranscript.build(
                        context.scope, parts.commit, parts.welcome, parts.tree, publication.origin,
                        publication.deployment, publication.family, context.expiresAtMicros,
                        publication.challenge, publication.nowMicros(),
                    )
                    if (transcript.manifestDigest != verified.manifestDigest) reject()
                    publication.signed?.prepare(verified, transcript, own, parts)
                    VerifiedRead(verified, transcript)
                }
            } finally { parts.wipe() }
        }
    }
}
