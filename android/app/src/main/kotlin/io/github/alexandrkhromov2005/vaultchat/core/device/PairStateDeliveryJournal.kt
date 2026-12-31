package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.Cursor
import android.database.DatabaseErrorHandler
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteDatabaseCorruptException
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.LinkOption

/**
 * Fresh v3 delivery-bound pending join. The public tuple is authenticated by
 * the native sealed AAD; SQLite metadata/digests alone never authorize ACK.
 * Only caller-held pair owner and live device-wide claim may install/read.
 */
internal object PairStateDeliveryJournal {
    private const val MAX_SEALED_BYTES = 1024 * 1024
    private fun reject(): Nothing = throw PairStateJournalRowsException()

    internal fun nativeScope(claim: KeyPackageJournal.PairClaim, binding: PairDeliveryJoinBinding): String {
        if (binding.ownerTrust <= 0L) reject()
        return DeviceIdentityCrypto.sha256Hex(
            "vault-chat/e2ee/pair-delivery-join/v1".encodeToByteArray() + byteArrayOf(0) +
                PairStateJournalRows.nativeJoinScopeDigest(claim).hexToByteArray() +
                PairDeliveryManifest.digest(binding.binding) + PairDeliveryManifest.digest(binding.manifestDigest) +
                ByteBuffer.allocate(8).putLong(binding.ownerTrust).array(),
        )
    }

    private fun localAck(scope: String, sealedDigest: String): String = DeviceIdentityCrypto.sha256Hex(
        "vault-chat/e2ee/pair-join-ack-id/v1".encodeToByteArray() + byteArrayOf(0) +
            scope.hexToByteArray() + ByteBuffer.allocate(8).putLong(1L).array() + sealedDigest.hexToByteArray(),
    )

    internal fun requireAbsent(file: File) {
        for (suffix in listOf("", "-wal", "-shm", "-journal")) {
            if (Files.exists(File(file.path + suffix).toPath(), LinkOption.NOFOLLOW_LINKS)) reject()
        }
    }

    private fun requireSealed(sealed: ByteArray) {
        if (sealed.size !in 1..MAX_SEALED_BYTES) reject()
    }

    /** Owner lock and all key domains already held. No replacement or cleanup on uncertainty. */
    fun installFresh(
        file: File,
        claim: KeyPackageJournal.PairClaim,
        binding: PairDeliveryJoinBinding,
        candidateReference: String,
        candidateGeneration: ULong,
        candidateEpoch: ULong,
        sealed: ByteArray,
        checkSession: () -> Unit,
    ) {
        if (candidateReference != claim.ref || candidateGeneration != 1uL ||
            candidateEpoch != PairDeliveryManifest.INITIAL_EPOCH
        ) reject()
        requireSealed(sealed)
        val nativeScope = nativeScope(claim, binding)
        val sealedDigest = DeviceIdentityCrypto.sha256Hex(sealed)
        requireAbsent(file)
        checkSession()
        if (!file.createNewFile()) reject()
        // Once the file exists, never delete it on failure or reopen as new.
        openExisting(file).use { db ->
            db.beginTransaction()
            try {
                PairStateJournalSchema.createDeliveryJoinPending(db)
                db.compileStatement(
                    "INSERT INTO pair_state (id, scope_digest, generation, sealed_digest, sealed, consumed_ref, " +
                        "wire_digest, consumed_trust_version, epoch, native_scope_digest, ack_id, phase, " +
                        "delivery_binding, manifest_digest, owner_trust_version) " +
                        "VALUES (1, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, 'join-ack-pending', ?, ?, ?)",
                ).use { stmt ->
                    stmt.bindString(1, claim.pairScopeDigest)
                    stmt.bindString(2, sealedDigest)
                    stmt.bindBlob(3, sealed)
                    stmt.bindString(4, claim.ref)
                    stmt.bindString(5, claim.wireDigest)
                    stmt.bindLong(6, claim.trustVersion)
                    stmt.bindBlob(7, ByteBuffer.allocate(8).putLong(1L).array())
                    stmt.bindString(8, nativeScope)
                    stmt.bindString(9, localAck(nativeScope, sealedDigest))
                    stmt.bindString(10, binding.binding)
                    stmt.bindString(11, binding.manifestDigest)
                    stmt.bindLong(12, binding.ownerTrust)
                    if (stmt.executeInsert() != 1L) reject()
                }
                checkSession()
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        }
        checkSession()
    }

    /** Temporary sealed read; caller must authenticate native state before release. */
    internal class Pending(
        val binding: PairDeliveryJoinBinding,
        val nativeScope: String,
        val localAckId: String,
        val sealed: ByteArray,
    )

    fun <T> readExisting(
        file: File,
        claim: KeyPackageJournal.PairClaim,
        use: (Pending) -> T,
    ): T = openExisting(file).use { db ->
        db.beginTransaction()
        try {
            PairStateJournalSchema.validateDeliveryJoinPending(db)
            val result = readPendingInTransaction(db, claim, use)
            db.setTransactionSuccessful()
            result
        } finally {
            db.endTransaction()
        }
    }

    private fun requireEmptyMessageJournals(db: SQLiteDatabase) {
        for (table in listOf("inbox", "outbox")) {
            db.rawQuery("SELECT 1 FROM main.$table LIMIT 1", null).use { if (it.moveToFirst()) reject() }
        }
    }

    private fun readHistoricalCiphertext(db: SQLiteDatabase, deployment: String, family: String): ByteArray =
        db.rawQuery(
            "SELECT CASE WHEN length(CAST(deployment AS BLOB)) = 36 THEN deployment END, " +
                "CASE WHEN length(CAST(family AS BLOB)) = 36 THEN family END, " +
                "CASE WHEN typeof(sealed) = 'blob' AND length(sealed) = ${PairStateJournalSchema.HISTORICAL_ACK_SEALED_BYTES} THEN sealed END " +
                "FROM main.pair_ack_observation WHERE id = 1 AND NOT EXISTS (SELECT 1 FROM main.pair_ack_observation WHERE id IS NOT 1) LIMIT 2", null,
        ).use { cursor ->
            if (!cursor.moveToFirst() || cursor.getType(0) != Cursor.FIELD_TYPE_STRING || cursor.getType(1) != Cursor.FIELD_TYPE_STRING ||
                cursor.getString(0) != deployment || cursor.getString(1) != family || cursor.getType(2) != Cursor.FIELD_TYPE_BLOB
            ) reject()
            val sealed = cursor.getBlob(2) ?: reject()
            if (sealed.size != PairStateJournalSchema.HISTORICAL_ACK_SEALED_BYTES || cursor.moveToNext()) {
                sealed.fill(0)
                reject()
            }
            sealed
        }

    private fun <T> historicalTransaction(
        file: File,
        claim: KeyPackageJournal.PairClaim,
        deployment: String,
        family: String,
        checkSession: () -> Unit,
        use: (SQLiteDatabase, Int, Pending) -> T,
    ): T {
        if (!DeviceIdentityCrypto.isCanonicalUuid(deployment) || !DeviceIdentityCrypto.isCanonicalUuid(family)) reject()
        checkSession()
        return openExisting(file).use { db ->
            db.beginTransaction()
            try {
                val version = PairStateJournalSchema.validateDeliveryOrHistoricalObservation(db)
                requireEmptyMessageJournals(db)
                val result = readPendingInTransaction(db, claim) { pending -> use(db, version, pending) }
                requireEmptyMessageJournals(db)
                checkSession()
                db.setTransactionSuccessful()
                result
            } finally { db.endTransaction() }
        }
    }

    /** Concrete-only resolver plumbing: v4 ciphertext must be checked by the
     * caller after native pending authentication. Generic v3 read remains strict. */
    internal fun <T> readHistoricalPending(
        file: File,
        claim: KeyPackageJournal.PairClaim,
        deployment: String,
        family: String,
        checkSession: () -> Unit,
        use: (Pending, ByteArray?) -> T,
    ): T = historicalTransaction(file, claim, deployment, family, checkSession) { db, version, pending ->
        val sealed = if (version == PairStateJournalSchema.HISTORICAL_ACK_OBSERVATION_SCHEMA_VERSION)
            readHistoricalCiphertext(db, deployment, family) else null
        try { use(pending, sealed) } finally { sealed?.fill(0) }
    }

    /**
     * Narrow owner-held transaction plumbing for the private concrete live
     * ACK flow. This object accepts no receipt or admission capability:
     * prepare must authenticate the exact native pending row and seal a new
     * live observation; verify must independently authenticate actual stored
     * bytes and compare them to the same live verified semantic receipt.
     * Existing v4 never calls prepare, replaces ciphertext, or changes phase.
     */
    internal fun storeHistoricalObservation(
        file: File,
        claim: KeyPackageJournal.PairClaim,
        deployment: String,
        family: String,
        checkSession: () -> Unit,
        prepare: (Pending) -> ByteArray,
        verify: (Pending, ByteArray) -> Unit,
    ) = historicalTransaction(file, claim, deployment, family, checkSession) { db, version, pending ->
        if (version == PairStateJournalSchema.DELIVERY_JOIN_PENDING_SCHEMA_VERSION) {
            val sealed = prepare(pending)
            try {
                if (sealed.size != PairStateJournalSchema.HISTORICAL_ACK_SEALED_BYTES) reject()
                checkSession()
                PairStateJournalSchema.addHistoricalAckObservationObjects(db)
                db.compileStatement("INSERT INTO main.pair_ack_observation(id, deployment, family, sealed) VALUES(1,?,?,?)").use { stmt ->
                    stmt.bindString(1, deployment)
                    stmt.bindString(2, family)
                    stmt.bindBlob(3, sealed)
                    if (stmt.executeInsert() != 1L) reject()
                }
                checkSession()
                PairStateJournalSchema.finishHistoricalAckObservation(db)
                val stored = readHistoricalCiphertext(db, deployment, family)
                try {
                    if (!stored.contentEquals(sealed)) reject()
                    verify(pending, stored)
                } finally { stored.fill(0) }
            } finally { sealed.fill(0) }
        } else {
            val stored = readHistoricalCiphertext(db, deployment, family)
            try { verify(pending, stored) } finally { stored.fill(0) }
        }
        PairStateJournalSchema.validateHistoricalAckObservation(db)
        // Re-read the exact same original native state before committing.
        readPendingInTransaction(db, claim) { reread ->
            if (reread.binding != pending.binding || reread.nativeScope != pending.nativeScope ||
                reread.localAckId != pending.localAckId || !reread.sealed.contentEquals(pending.sealed)
            ) reject()
        }
        checkSession()
    }

    /**
     * Exact row projection inside the caller-owned transaction, after exact
     * schema verification. Native authentication via [use] is synchronous
     * and still executes before the read transaction commits; sealed bytes
     * never leave this callback unwiped.
     */
    private fun <T> readPendingInTransaction(
        db: SQLiteDatabase,
        claim: KeyPackageJournal.PairClaim,
        use: (Pending) -> T,
    ): T {
        if (!db.inTransaction()) reject()
        return db.rawQuery(
            "SELECT CASE WHEN length(CAST(delivery_binding AS BLOB)) = 64 THEN delivery_binding END, " +
                "CASE WHEN length(CAST(manifest_digest AS BLOB)) = 64 THEN manifest_digest END, owner_trust_version, " +
                "CASE WHEN length(CAST(native_scope_digest AS BLOB)) = 64 THEN native_scope_digest END, " +
                "CASE WHEN length(CAST(ack_id AS BLOB)) = 64 THEN ack_id END, " +
                "CASE WHEN length(CAST(sealed_digest AS BLOB)) = 64 THEN sealed_digest END, " +
                "CASE WHEN typeof(sealed) = 'blob' AND length(sealed) BETWEEN 1 AND $MAX_SEALED_BYTES THEN sealed END, " +
                "CASE WHEN typeof(epoch) = 'blob' AND length(epoch) = 8 THEN epoch END " +
                "FROM pair_state WHERE id = 1 AND scope_digest = ? AND consumed_ref = ? AND wire_digest = ? " +
                "AND consumed_trust_version = ? AND generation = 1 AND phase = 'join-ack-pending' " +
                "AND NOT EXISTS (SELECT 1 FROM pair_state WHERE id IS NOT 1) LIMIT 2",
            arrayOf(claim.pairScopeDigest, claim.ref, claim.wireDigest, claim.trustVersion.toString()),
        ).use { cursor ->
            if (!cursor.moveToFirst() || cursor.getType(2) != Cursor.FIELD_TYPE_INTEGER ||
                cursor.getType(6) != Cursor.FIELD_TYPE_BLOB || cursor.getType(7) != Cursor.FIELD_TYPE_BLOB
            ) reject()
            for (column in listOf(0, 1, 3, 4, 5)) {
                if (cursor.getType(column) != Cursor.FIELD_TYPE_STRING) reject()
            }
            val binding = PairDeliveryJoinBinding(cursor.getString(0), cursor.getString(1), cursor.getLong(2))
            val nativeScope = nativeScope(claim, binding)
            val sealed = cursor.getBlob(6) ?: reject()
            try {
                requireSealed(sealed)
                val sealedDigest = DeviceIdentityCrypto.sha256Hex(sealed)
                val ack = localAck(nativeScope, sealedDigest)
                if (cursor.getString(3) != nativeScope || cursor.getString(4) != ack ||
                    cursor.getString(5) != sealedDigest || !cursor.getBlob(7).contentEquals(
                        ByteBuffer.allocate(8).putLong(1L).array(),
                    ) || cursor.moveToNext()
                ) reject()
                use(Pending(binding, nativeScope, ack, sealed))
            } finally {
                sealed.fill(0)
            }
        }
    }

    /** Protected existing path, DELETE/FULL only; no permissive recovery or reset. */
    internal fun openExisting(file: File): SQLiteDatabase {
        requireExistingJournalFile(file)
        val db = SQLiteDatabase.openDatabase(
            file.path, null, SQLiteDatabase.OPEN_READWRITE,
            object : DatabaseErrorHandler {
                override fun onCorruption(dbObj: SQLiteDatabase) { throw SQLiteDatabaseCorruptException() }
            },
        )
        try {
            requireExistingJournalFile(file)
            db.rawQuery("PRAGMA journal_mode", null).use { cursor ->
                if (!cursor.moveToFirst() || cursor.getString(0)?.lowercase() !in setOf("delete", "truncate", "persist") ||
                    cursor.moveToNext()
                ) reject()
            }
            db.rawQuery("PRAGMA journal_mode = DELETE", null).use { cursor ->
                if (!cursor.moveToFirst() || !cursor.getString(0).equals("delete", ignoreCase = true) || cursor.moveToNext()) reject()
            }
            requireExistingJournalFile(file)
            db.execSQL("PRAGMA synchronous = FULL")
            db.rawQuery("PRAGMA synchronous", null).use { cursor ->
                if (!cursor.moveToFirst() || cursor.getInt(0) != 2 || cursor.moveToNext()) reject()
            }
            db.setForeignKeyConstraintsEnabled(true)
            db.execSQL("PRAGMA recursive_triggers = ON")
            return db
        } catch (e: Throwable) {
            db.close()
            throw e
        }
    }
}

/** Local pending result only. Never a server receipt, signer, or unlocked session. */
internal data class PendingDeliveryJoin(
    val binding: PairDeliveryJoinBinding,
    val consumedReference: String,
    val keyPackageWireDigest: String,
    val recipientTrust: Long,
    val localAckIdentity: String,
)
