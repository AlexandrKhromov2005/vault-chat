package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.LinkOption
import java.util.concurrent.atomic.AtomicBoolean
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
 * Fresh owner-only journal prerequisite. All methods require caller-held
 * exact pair owner lock and scoped keys; recovery requires existing-only
 * key loading. No generic candidate export, PUBLISH or admission. A future
 * concrete identity/TAKE coordinator will reserve before creating exactly
 * one fresh native owner candidate. This layer never supplies a candidate.
 */
internal object PairStateOwnerJournal {
    private const val MAX_SEALED = 1024 * 1024
    private const val MAX_COMMIT = 128 * 1024
    private const val MAX_WELCOME = 64 * 1024
    private const val MAX_TREE = 128 * 1024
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
    )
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
                    VerifiedRead(verified, transcript)
                }
            } finally { parts.wipe() }
        }
    }
}
