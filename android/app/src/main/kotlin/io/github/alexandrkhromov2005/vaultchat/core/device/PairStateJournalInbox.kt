package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import kotlinx.coroutines.CancellationException

/** Generic inbox rejection without database, SQL, scope, record or ciphertext details. */
internal open class PairStateJournalInboxException internal constructor(
    message: String = "pair state journal inbox unavailable",
) : Exception(message)

/** A write transaction could not be ended with a confirmed outcome. */
internal class PairStateJournalInboxUncertainCommitException :
    PairStateJournalInboxException("pair state journal inbox commit uncertain")

/**
 * Internal, unactivated pair-state journal incoming CAS and immutable inbox
 * row primitive for schema v1.
 *
 * This object owns only the compare-and-swap of the opaque sealed pair state
 * and the coupled immutable inbox insert. It never opens a database file,
 * acquires the owner lock, accesses wrapping keys, encrypts or decrypts,
 * inspects raw plaintext, computes an unkeyed plaintext digest, performs
 * transport, or activates a product flow. The caller owns the protected
 * database, validates the actual sealed inbox record, cryptographic envelope,
 * digests and durable anchor, and keeps all key and crypto validation outside
 * this primitive; these bytes are opaque ciphertext.
 *
 * [commit] requires no active transaction, owns its explicit non-nested
 * `beginTransaction`/`setTransactionSuccessful`/`endTransaction`, and returns
 * [Unit] only after `endTransaction` completes successfully. A failure before
 * the transaction is marked successful rolls back the state update and inbox
 * insert if rollback completes. Failure ending the write transaction is
 * signalled as [PairStateJournalInboxUncertainCommitException]. Any failure
 * (including cancellation) is not proof of rollback: the caller must reopen
 * and check the stored record ID and exact state before deciding how to
 * proceed, never re-decrypting or releasing plaintext before the commit is
 * confirmed. [readCommitted] owns a separate nonnested transaction and
 * returns only after it ends.
 *
 * Failures throw a generic [PairStateJournalInboxException] with no cause or
 * details. Coroutine cancellation is rethrown unchanged.
 */
internal object PairStateJournalInbox {
    private const val DIGEST_HEX_LENGTH = 64
    private const val MAX_SEALED_STATE_BYTES = 1024 * 1024
    private const val MAX_INBOX_SEALED_BYTES = 1024 * 1024

    private const val UPDATE_STATE_SQL =
        "UPDATE pair_state " +
            "SET generation = generation + 1, sealed_digest = ?, sealed = ? " +
            "WHERE id = 1 AND scope_digest = ? AND generation = ? " +
            "AND sealed_digest = ? AND sealed = ?"

    private const val INSERT_INBOX_SQL =
        "INSERT INTO inbox " +
            "(pair_id, record_id, generation, state_digest, record_digest, sealed) " +
            "VALUES (1, ?, ?, ?, ?, ?)"

    private const val READ_INBOX_SQL =
        "SELECT " +
            "CASE WHEN typeof(record_id) = 'text' AND " +
            "length(record_id) = 36 AND " +
            "length(CAST(record_id AS BLOB)) = 36 " +
            "THEN record_id ELSE NULL END, " +
            "CASE WHEN typeof(generation) = 'integer' AND generation > 0 " +
            "THEN generation ELSE NULL END, " +
            "CASE WHEN typeof(state_digest) = 'text' AND " +
            "length(state_digest) = $DIGEST_HEX_LENGTH AND " +
            "length(CAST(state_digest AS BLOB)) = $DIGEST_HEX_LENGTH " +
            "THEN state_digest ELSE NULL END, " +
            "CASE WHEN typeof(record_digest) = 'text' AND " +
            "length(record_digest) = $DIGEST_HEX_LENGTH AND " +
            "length(CAST(record_digest AS BLOB)) = $DIGEST_HEX_LENGTH " +
            "THEN record_digest ELSE NULL END, " +
            "CASE WHEN typeof(sealed) = 'blob' AND " +
            "length(sealed) BETWEEN 1 AND $MAX_INBOX_SEALED_BYTES " +
            "THEN sealed ELSE NULL END " +
            "FROM inbox WHERE pair_id = 1 AND record_id = ? LIMIT 2"

    /**
     * Immutable inbox metadata plus opaque sealed bytes held privately. The
     * only way to read the bytes is [copySealed], which always returns a fresh
     * copy, so callers cannot retain a mutable alias to the stored array.
     */
    internal class InboxRecord internal constructor(
        val recordId: String,
        val generation: Long,
        val stateDigest: String,
        val recordDigest: String,
        sealed: ByteArray,
    ) {
        private val sealedBytes: ByteArray = sealed.copyOf()

        fun copySealed(): ByteArray = sealedBytes.copyOf()
    }

    /**
     * Atomically advances `pair_state` from [expectedGeneration] and
     * [expectedSealed] to [nextSealed] with generation plus one, and inserts
     * the coupled immutable `inbox` row for [recordId] carrying
     * [sealedInboxRecord] and its digests.
     *
     * Requires an inactive database transaction. All inputs are validated and
     * the three opaque arrays are size-bounded before defensive copies are
     * made; digests and SQL bindings use those same copies. The old state must
     * match [expectedScopeDigest], [expectedGeneration], its exact digest and
     * exact bytes as returned by [PairStateJournalRows.readState]. The update
     * must affect exactly one row and the plain `INSERT` (never replace/ignore)
     * must succeed. The transaction is marked successful only after both
     * writes and then ended; [Unit] is returned only after [endTransaction]
     * succeeds. No result or byte array is released inside the transaction.
     *
     * If validation, state comparison, update, insert, cap, duplicate or
     * commit fails, the transaction is not marked successful and
     * `endTransaction` rolls it back where SQLite permits; a commit failure is
     * explicitly uncertain. After any failed or cancelled write, reopen and
     * inspect the exact state and stored ID via [readCommitted] before deciding
     * whether an operation must be recovered. Never assume rollback,
     * reprocess a committed incoming MLS envelope or release plaintext before
     * the commit is confirmed. A committed inbox record may be opened with
     * its independent key and authenticated metadata after confirmation.
     */
    fun commit(
        database: SQLiteDatabase,
        expectedScopeDigest: String,
        expectedGeneration: Long,
        expectedSealed: ByteArray,
        recordId: String,
        nextSealed: ByteArray,
        sealedInboxRecord: ByteArray,
    ) = guarded {
        if (database.inTransaction()) fail()
        requireScopeDigest(expectedScopeDigest)
        if (expectedGeneration <= 0L || expectedGeneration >= Long.MAX_VALUE) fail()
        val canonicalRecordId =
            DeviceIdentityCrypto.requireCanonicalUuid(recordId, "record ID")
        requireBytes(expectedSealed, 1, MAX_SEALED_STATE_BYTES)
        requireBytes(nextSealed, 1, MAX_SEALED_STATE_BYTES)
        requireBytes(sealedInboxRecord, 1, MAX_INBOX_SEALED_BYTES)

        val expectedCopy = expectedSealed.copyOf()
        val nextCopy = nextSealed.copyOf()
        val sealedInboxCopy = sealedInboxRecord.copyOf()
        try {
            if (nextCopy.contentEquals(expectedCopy)) fail()
            val expectedDigest = DeviceIdentityCrypto.sha256Hex(expectedCopy)
            val nextDigest = DeviceIdentityCrypto.sha256Hex(nextCopy)
            val recordDigest = DeviceIdentityCrypto.sha256Hex(sealedInboxCopy)
            val nextGeneration = expectedGeneration + 1L

            database.beginTransaction()
            try {
                val current = PairStateJournalRows.readState(database, expectedScopeDigest)
                val storedSealed = current.copySealed()
                try {
                    if (current.generation != expectedGeneration ||
                        current.sealedDigest != expectedDigest ||
                        !storedSealed.contentEquals(expectedCopy)
                    ) {
                        fail()
                    }
                } finally {
                    storedSealed.fill(0)
                }

                updateState(
                    database = database,
                    expectedScopeDigest = expectedScopeDigest,
                    expectedGeneration = expectedGeneration,
                    expectedDigest = expectedDigest,
                    expectedSealed = expectedCopy,
                    nextDigest = nextDigest,
                    nextSealed = nextCopy,
                )
                insertInbox(
                    database = database,
                    recordId = canonicalRecordId,
                    generation = nextGeneration,
                    stateDigest = nextDigest,
                    recordDigest = recordDigest,
                    sealed = sealedInboxCopy,
                )
                database.setTransactionSuccessful()
            } finally {
                try {
                    database.endTransaction()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    // Even a failed rollback can leave the outcome unknown.
                    // Do not leak the underlying database error details.
                    throw PairStateJournalInboxUncertainCommitException()
                }
            }
        } finally {
            expectedCopy.fill(0)
            nextCopy.fill(0)
            sealedInboxCopy.fill(0)
        }
    }

    /**
     * Reads the committed-state inbox record for [recordId] inside a separate
     * nonnested transaction owned by this method. Validates the schema and
     * current [PairStateJournalRows.readState] first, then uses a bounded
     * bound-ID query expecting zero or one row. The row must carry a canonical
     * UUID and digests, a positive generation no greater than the current state
     * generation, a state digest matching the current state when the generation
     * is current, and an exact sealed record digest. Returns null when absent or
     * a copy-protected [InboxRecord] when present.
     *
     * Rejects a nested transaction and returns only after its own transaction
     * ends successfully. Callers must still retain ownership, validate the
     * actual cryptographic record and anchor, and keep key/crypto validation
     * outside this primitive before releasing any plaintext.
     */
    fun readCommitted(
        database: SQLiteDatabase,
        expectedScopeDigest: String,
        recordId: String,
    ): InboxRecord? = guarded {
        if (database.inTransaction()) fail()
        requireScopeDigest(expectedScopeDigest)
        val canonicalRecordId =
            DeviceIdentityCrypto.requireCanonicalUuid(recordId, "record ID")
        database.beginTransaction()
        try {
            val result = readCommittedRow(database, expectedScopeDigest, canonicalRecordId)
            database.setTransactionSuccessful()
            result
        } finally {
            database.endTransaction()
        }
    }

    private fun readCommittedRow(
        database: SQLiteDatabase,
        expectedScopeDigest: String,
        canonicalRecordId: String,
    ): InboxRecord? {
        val current = PairStateJournalRows.readState(database, expectedScopeDigest)
        return database.rawQuery(
            READ_INBOX_SQL,
            arrayOf(canonicalRecordId),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return@use null
            if (cursor.getType(0) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(1) != Cursor.FIELD_TYPE_INTEGER ||
                cursor.getType(2) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(3) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(4) != Cursor.FIELD_TYPE_BLOB
            ) {
                fail()
            }
            val storedRecordId = cursor.getString(0) ?: fail()
            if (storedRecordId != canonicalRecordId) fail()
            val generation = cursor.getLong(1)
            if (generation <= 0L || generation > current.generation) fail()
            val stateDigest = cursor.getString(2) ?: fail()
            requireDigest(stateDigest)
            if (generation == current.generation && stateDigest != current.sealedDigest) fail()
            val recordDigest = cursor.getString(3) ?: fail()
            requireDigest(recordDigest)
            val sealed = cursor.getBlob(4) ?: fail()
            try {
                if (sealed.size !in 1..MAX_INBOX_SEALED_BYTES) fail()
                if (DeviceIdentityCrypto.sha256Hex(sealed) != recordDigest) fail()
                if (cursor.moveToNext()) fail()
                InboxRecord(
                    recordId = storedRecordId,
                    generation = generation,
                    stateDigest = stateDigest,
                    recordDigest = recordDigest,
                    sealed = sealed,
                )
            } finally {
                sealed.fill(0)
            }
        }
    }

    private fun updateState(
        database: SQLiteDatabase,
        expectedScopeDigest: String,
        expectedGeneration: Long,
        expectedDigest: String,
        expectedSealed: ByteArray,
        nextDigest: String,
        nextSealed: ByteArray,
    ) {
        database.compileStatement(UPDATE_STATE_SQL).use { statement ->
            statement.bindString(1, nextDigest)
            statement.bindBlob(2, nextSealed)
            statement.bindString(3, expectedScopeDigest)
            statement.bindLong(4, expectedGeneration)
            statement.bindString(5, expectedDigest)
            statement.bindBlob(6, expectedSealed)
            if (statement.executeUpdateDelete() != 1) fail()
        }
    }

    private fun insertInbox(
        database: SQLiteDatabase,
        recordId: String,
        generation: Long,
        stateDigest: String,
        recordDigest: String,
        sealed: ByteArray,
    ) {
        database.compileStatement(INSERT_INBOX_SQL).use { statement ->
            statement.bindString(1, recordId)
            statement.bindLong(2, generation)
            statement.bindString(3, stateDigest)
            statement.bindString(4, recordDigest)
            statement.bindBlob(5, sealed)
            if (statement.executeInsert() == -1L) fail()
        }
    }

    private fun requireBytes(value: ByteArray, min: Int, max: Int) {
        if (value.size !in min..max) fail()
    }

    private fun requireScopeDigest(digest: String) {
        requireDigest(digest)
        if (digest.all { it == '0' }) fail()
    }

    private fun requireDigest(digest: String) {
        if (digest.length != DIGEST_HEX_LENGTH ||
            digest.any { it !in '0'..'9' && it !in 'a'..'f' }
        ) {
            fail()
        }
    }

    private fun <T> guarded(block: () -> T): T =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: PairStateJournalInboxException) {
            throw e
        } catch (_: Exception) {
            fail()
        }

    private fun fail(): Nothing = throw PairStateJournalInboxException()
}
