package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import java.nio.ByteBuffer
import kotlinx.coroutines.CancellationException

/** Generic row-primitive rejection without database, SQL, scope or record details. */
internal class PairStateJournalRowsException :
    Exception("pair state journal rows unavailable")

/**
 * Internal private row initialization and read primitive for pair-state schema
 * v1. It never opens a database file, acquires the owner lock, accesses
 * wrapping keys, creates or repairs schema, or exposes a product API. Both
 * operations require an existing caller-owned [SQLiteDatabase] transaction and
 * verify [PairStateJournalSchema.validate] before touching the row.
 *
 * Callers must protect the database path and owner lock, check the actual
 * cryptographic record, expected scope digest and generation anchors, and
 * commit the enclosing transaction before releasing any result. Neither
 * [initialize] nor [readState] begins, commits, rolls back or repairs anything.
 * A [State] is an internal read result, not a commit receipt or release API.
 * Failures throw a generic [PairStateJournalRowsException] with no cause or
 * details; coroutine cancellation is rethrown unchanged.
 */
internal object PairStateJournalRows {
    private const val DIGEST_HEX_LENGTH = 64
    private const val MAX_SEALED_STATE_BYTES = 1024 * 1024
    private const val ZERO_DIGEST =
        "0000000000000000000000000000000000000000000000000000000000000000"

    private const val READ_STATE_SQL =
        "SELECT " +
            "CASE WHEN typeof(id) = 'integer' AND id = 1 THEN id ELSE NULL END, " +
            "CASE WHEN typeof(scope_digest) = 'text' AND " +
            "length(scope_digest) = $DIGEST_HEX_LENGTH AND " +
            "length(CAST(scope_digest AS BLOB)) = $DIGEST_HEX_LENGTH " +
            "THEN scope_digest ELSE NULL END, " +
            "CASE WHEN typeof(generation) = 'integer' AND generation > 0 " +
            "THEN generation ELSE NULL END, " +
            "CASE WHEN typeof(sealed_digest) = 'text' AND " +
            "length(sealed_digest) = $DIGEST_HEX_LENGTH AND " +
            "length(CAST(sealed_digest AS BLOB)) = $DIGEST_HEX_LENGTH " +
            "THEN sealed_digest ELSE NULL END, " +
            "CASE WHEN typeof(sealed) = 'blob' AND " +
            "length(sealed) BETWEEN 1 AND $MAX_SEALED_STATE_BYTES " +
            "THEN sealed ELSE NULL END " +
            "FROM pair_state LIMIT 2"

    /**
     * Immutable metadata plus opaque sealed bytes held privately. The only
     * way to read the bytes is [copySealed], which always returns a fresh
     * copy, so callers cannot retain a mutable alias to the stored array.
     */
    internal class State internal constructor(
        val generation: Long,
        val scopeDigest: String,
        val sealedDigest: String,
        sealed: ByteArray,
    ) {
        private val sealedBytes: ByteArray = sealed.copyOf()

        fun copySealed(): ByteArray = sealedBytes.copyOf()
    }

    /**
     * Inserts the singleton `id = 1`, `generation = 1` pair-state row inside
     * the caller's validated transaction. [initialSealed] is an opaque BLOB
     * bounded to 1..1 MiB and copied once before hashing and binding so later
     * caller mutation cannot diverge the stored ciphertext from its digest.
     * Uses a plain bound INSERT (never OR REPLACE/IGNORE) and returns no data.
     */
    fun initialize(
        database: SQLiteDatabase,
        expectedScopeDigest: String,
        initialSealed: ByteArray,
    ) = guarded {
        requireScopeDigest(expectedScopeDigest)
        requireSealedSize(initialSealed)
        PairStateJournalSchema.validate(database)
        val sealedCopy = initialSealed.copyOf()
        try {
            val sealedDigest = DeviceIdentityCrypto.sha256Hex(sealedCopy)
            database.compileStatement(
                "INSERT INTO pair_state " +
                    "(id, scope_digest, generation, sealed_digest, sealed) " +
                    "VALUES (1, ?, 1, ?, ?)",
            ).use { statement ->
                statement.bindString(1, expectedScopeDigest)
                statement.bindString(2, sealedDigest)
                statement.bindBlob(3, sealedCopy)
                if (statement.executeInsert() != 1L) fail()
            }
        } finally {
            sealedCopy.fill(0)
        }
    }

    /**
     * Reads exactly one `id = 1` pair-state row inside the caller's validated
     * transaction using a bounded guarded projection. The returned [State]
     * has been checked for exact scope, positive integer generation, canonical
     * sealed digest and digest match against the opaque bytes. Missing or
     * extra rows fail without repair.
     */
    fun readState(
        database: SQLiteDatabase,
        expectedScopeDigest: String,
    ): State = guarded {
        requireScopeDigest(expectedScopeDigest)
        PairStateJournalSchema.validate(database)
        database.rawQuery(READ_STATE_SQL, null).use { cursor ->
            if (!cursor.moveToFirst() ||
                cursor.getType(0) != Cursor.FIELD_TYPE_INTEGER ||
                cursor.getType(1) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(2) != Cursor.FIELD_TYPE_INTEGER ||
                cursor.getType(3) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(4) != Cursor.FIELD_TYPE_BLOB ||
                cursor.getLong(0) != 1L
            ) {
                fail()
            }
            val scopeDigest = cursor.getString(1) ?: fail()
            if (scopeDigest != expectedScopeDigest) fail()
            val generation = cursor.getLong(2)
            if (generation <= 0L) fail()
            val sealedDigest = cursor.getString(3) ?: fail()
            requireDigest(sealedDigest)
            val sealed = cursor.getBlob(4) ?: fail()
            try {
                if (sealed.size !in 1..MAX_SEALED_STATE_BYTES) fail()
                if (DeviceIdentityCrypto.sha256Hex(sealed) != sealedDigest) fail()
                if (cursor.moveToNext()) fail()
                State(
                    generation = generation,
                    scopeDigest = scopeDigest,
                    sealedDigest = sealedDigest,
                    sealed = sealed,
                )
            } finally {
                sealed.fill(0)
            }
        }
    }

    /** Claim-bound AAD scope, not the raw pair file identity. Fixed fields, no textual concatenation. */
    fun nativeJoinScopeDigest(claim: KeyPackageJournal.PairClaim): String = guarded {
        requireScopeDigest(claim.pairScopeDigest)
        requireScopeDigest(claim.ref)
        requireDigest(claim.wireDigest)
        if (claim.trustVersion <= 0L) fail()
        DeviceIdentityCrypto.sha256Hex(
            "vault-chat/e2ee/pair-join-claim/v1".encodeToByteArray() + byteArrayOf(0) +
                claim.pairScopeDigest.hexToByteArray() + claim.ref.hexToByteArray() +
                claim.wireDigest.hexToByteArray() + ByteBuffer.allocate(8).putLong(claim.trustVersion).array(),
        )
    }

    private fun encodeEpoch(epoch: ULong): ByteArray = ByteBuffer.allocate(8).putLong(epoch.toLong()).array()

    private fun ackId(nativeScope: String, epoch: ULong, stateDigest: String): String =
        DeviceIdentityCrypto.sha256Hex(
            "vault-chat/e2ee/pair-join-ack-id/v1".encodeToByteArray() + byteArrayOf(0) +
                nativeScope.hexToByteArray() + encodeEpoch(epoch) + stateDigest.hexToByteArray(),
        )

    /** Pending ACK identity is internal, not an ACK protocol or release authorization. */
    internal class JoinedPending internal constructor(
        val state: State,
        val epoch: ULong,
        val nativeScopeDigest: String,
        val acknowledgementId: String,
    )

    /**
     * Install native generation-1 candidate and join-ack-pending as ONE row.
     * Caller MUST hold pair owner, have a fresh committed device journal claim,
     * use nativeJoinScopeDigest(claim) for fresh Welcome FFI, and validate active
     * session/current trust. Inputs are local candidate fields, never server data.
     * No transaction commit or acknowledgement occurs here; the owner is
     * responsible for committing and authenticating reopening before ACK.
     */
    fun initializeJoined(
        database: SQLiteDatabase,
        expectedPairScope: String,
        claim: KeyPackageJournal.PairClaim,
        candidateReference: String,
        candidateGeneration: ULong,
        epoch: ULong,
        initialSealed: ByteArray,
    ) = guarded {
        requireScopeDigest(expectedPairScope)
        if (claim.pairScopeDigest != expectedPairScope || candidateReference != claim.ref || candidateGeneration != 1uL) fail()
        val nativeScope = nativeJoinScopeDigest(claim)
        requireSealedSize(initialSealed)
        PairStateJournalSchema.validateJoinPending(database)
        val sealed = initialSealed.copyOf()
        try {
            val digest = DeviceIdentityCrypto.sha256Hex(sealed)
            database.compileStatement(
                "INSERT INTO pair_state (id, scope_digest, generation, sealed_digest, sealed, consumed_ref, " +
                    "wire_digest, consumed_trust_version, epoch, native_scope_digest, ack_id, phase) " +
                    "VALUES (1, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, 'join-ack-pending')",
            ).use { statement ->
                statement.bindString(1, expectedPairScope)
                statement.bindString(2, digest)
                statement.bindBlob(3, sealed)
                statement.bindString(4, claim.ref)
                statement.bindString(5, claim.wireDigest)
                statement.bindLong(6, claim.trustVersion)
                statement.bindBlob(7, encodeEpoch(epoch))
                statement.bindString(8, nativeScope)
                statement.bindString(9, ackId(nativeScope, epoch, digest))
                if (statement.executeInsert() != 1L) fail()
            }
        } finally {
            sealed.fill(0)
        }
    }

    /**
     * Recovery read: exact claim metadata and digest match only. Caller must
     * re-check the device journal claim and authenticate sealed state using
     * the returned epoch, generation 1 and native scope before any ACK retry.
     * This never reprocesses Welcome, exposes plaintext or activates sending.
     */
    fun readJoinedPending(
        database: SQLiteDatabase,
        expectedPairScope: String,
        claim: KeyPackageJournal.PairClaim,
    ): JoinedPending = guarded {
        requireScopeDigest(expectedPairScope)
        if (claim.pairScopeDigest != expectedPairScope) fail()
        val nativeScope = nativeJoinScopeDigest(claim)
        PairStateJournalSchema.validateJoinPending(database)
        database.rawQuery(
            "SELECT CASE WHEN typeof(sealed_digest) = 'text' AND " +
                "length(CAST(sealed_digest AS BLOB)) = $DIGEST_HEX_LENGTH THEN sealed_digest END, " +
                "CASE WHEN typeof(sealed) = 'blob' AND length(sealed) BETWEEN 1 AND $MAX_SEALED_STATE_BYTES THEN sealed END, " +
                "CASE WHEN typeof(epoch) = 'blob' AND length(epoch) = 8 THEN epoch END, " +
                "CASE WHEN typeof(ack_id) = 'text' AND length(CAST(ack_id AS BLOB)) = $DIGEST_HEX_LENGTH THEN ack_id END " +
                "FROM pair_state WHERE id = 1 AND scope_digest = ? AND generation = 1 AND consumed_ref = ? " +
                "AND wire_digest = ? AND consumed_trust_version = ? AND native_scope_digest = ? " +
                "AND phase = 'join-ack-pending' AND NOT EXISTS (SELECT 1 FROM pair_state WHERE id IS NOT 1) LIMIT 2",
            arrayOf(expectedPairScope, claim.ref, claim.wireDigest, claim.trustVersion.toString(), nativeScope),
        ).use { cursor ->
            if (!cursor.moveToFirst() || cursor.getType(0) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(1) != Cursor.FIELD_TYPE_BLOB || cursor.getType(2) != Cursor.FIELD_TYPE_BLOB ||
                cursor.getType(3) != Cursor.FIELD_TYPE_STRING
            ) fail()
            val digest = cursor.getString(0) ?: fail()
            requireDigest(digest)
            val sealed = cursor.getBlob(1) ?: fail()
            try {
                requireSealedSize(sealed)
                if (DeviceIdentityCrypto.sha256Hex(sealed) != digest) fail()
                val epochBytes = cursor.getBlob(2) ?: fail()
                if (epochBytes.size != 8) fail()
                val epoch = ByteBuffer.wrap(epochBytes).long.toULong()
                val ack = cursor.getString(3) ?: fail()
                if (ack != ackId(nativeScope, epoch, digest) || cursor.moveToNext()) fail()
                JoinedPending(State(1, expectedPairScope, digest, sealed), epoch, nativeScope, ack)
            } finally {
                sealed.fill(0)
            }
        }
    }

    private fun requireScopeDigest(expectedScopeDigest: String) {
        if (expectedScopeDigest.length != DIGEST_HEX_LENGTH ||
            expectedScopeDigest == ZERO_DIGEST ||
            expectedScopeDigest.any { it !in '0'..'9' && it !in 'a'..'f' }
        ) {
            fail()
        }
    }

    private fun requireDigest(digest: String) {
        if (digest.length != DIGEST_HEX_LENGTH ||
            digest.any { it !in '0'..'9' && it !in 'a'..'f' }
        ) {
            fail()
        }
    }

    private fun requireSealedSize(sealed: ByteArray) {
        if (sealed.size !in 1..MAX_SEALED_STATE_BYTES) fail()
    }

    private fun <T> guarded(block: () -> T): T =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: PairStateJournalRowsException) {
            throw e
        } catch (_: Exception) {
            fail()
        }

    private fun fail(): Nothing = throw PairStateJournalRowsException()
}
