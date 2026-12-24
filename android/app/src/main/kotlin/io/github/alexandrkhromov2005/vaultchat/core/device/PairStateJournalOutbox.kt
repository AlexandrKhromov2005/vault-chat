package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import kotlinx.coroutines.CancellationException

/** Generic outbox rejection without database, SQL, scope, record or envelope details. */
internal open class PairStateJournalOutboxException internal constructor(
    message: String = "pair state journal outbox unavailable",
) : Exception(message)

/** A write transaction could not be ended with a confirmed outcome. */
internal class PairStateJournalOutboxUncertainCommitException :
    PairStateJournalOutboxException("pair state journal outbox commit uncertain")

/**
 * Internal, unactivated pair-state journal outgoing CAS and immutable outbox
 * row primitive for schema v1.
 *
 * This object owns only the compare-and-swap of the opaque sealed pair state
 * and the coupled immutable outbox insert. It never opens a database file,
 * acquires the owner lock, accesses wrapping keys, encrypts or decrypts,
 * inspects plaintext, performs transport, or activates a product flow. The
 * caller owns the protected database and validates the actual envelope bytes,
 * cryptographic envelope, digests and durable anchor; these bytes are opaque.
 *
 * [commit] requires no active transaction, owns its explicit non-nested
 * `beginTransaction`/`setTransactionSuccessful`/`endTransaction`, and returns
 * [Unit] only after `endTransaction` completes successfully. A failure before
 * the transaction is marked successful rolls back the state update and outbox
 * insert if rollback completes. Failure ending the write transaction is
 * signalled as [PairStateJournalOutboxUncertainCommitException]. Any failure
 * (including cancellation) is not proof of rollback: the caller must reopen
 * and check the stored message ID and exact state before deciding how to
 * proceed, never assuming a new encryption is safe. [readCommitted]
 * owns a separate nonnested transaction and returns only after it ends.
 *
 * Failures throw a generic [PairStateJournalOutboxException] with no cause or
 * details. Coroutine cancellation is rethrown unchanged.
 */
internal object PairStateJournalOutbox {
    private const val DIGEST_HEX_LENGTH = 64
    private const val MAX_SEALED_STATE_BYTES = 1024 * 1024
    private const val MAX_OUTBOX_ENVELOPE_BYTES = 64 * 1024

    private const val UPDATE_STATE_SQL =
        "UPDATE pair_state " +
            "SET generation = generation + 1, sealed_digest = ?, sealed = ? " +
            "WHERE id = 1 AND scope_digest = ? AND generation = ? " +
            "AND sealed_digest = ? AND sealed = ?"

    private const val INSERT_OUTBOX_SQL =
        "INSERT INTO outbox " +
            "(pair_id, client_message_id, generation, state_digest, envelope_digest, envelope) " +
            "VALUES (1, ?, ?, ?, ?, ?)"

    private const val READ_OUTBOX_SQL =
        "SELECT " +
            "CASE WHEN typeof(client_message_id) = 'text' AND " +
            "length(client_message_id) = 36 AND " +
            "length(CAST(client_message_id AS BLOB)) = 36 " +
            "THEN client_message_id ELSE NULL END, " +
            "CASE WHEN typeof(generation) = 'integer' AND generation > 0 " +
            "THEN generation ELSE NULL END, " +
            "CASE WHEN typeof(state_digest) = 'text' AND " +
            "length(state_digest) = $DIGEST_HEX_LENGTH AND " +
            "length(CAST(state_digest AS BLOB)) = $DIGEST_HEX_LENGTH " +
            "THEN state_digest ELSE NULL END, " +
            "CASE WHEN typeof(envelope_digest) = 'text' AND " +
            "length(envelope_digest) = $DIGEST_HEX_LENGTH AND " +
            "length(CAST(envelope_digest AS BLOB)) = $DIGEST_HEX_LENGTH " +
            "THEN envelope_digest ELSE NULL END, " +
            "CASE WHEN typeof(envelope) = 'blob' AND " +
            "length(envelope) BETWEEN 1 AND $MAX_OUTBOX_ENVELOPE_BYTES " +
            "THEN envelope ELSE NULL END " +
            "FROM outbox WHERE pair_id = 1 AND client_message_id = ? LIMIT 2"

    /**
     * Immutable outbox metadata plus opaque envelope bytes held privately. The
     * only way to read the bytes is [copyEnvelope], which always returns a
     * fresh copy, so callers cannot retain a mutable alias to the stored array.
     */
    internal class OutboxRecord internal constructor(
        val clientMessageId: String,
        val generation: Long,
        val stateDigest: String,
        val envelopeDigest: String,
        envelope: ByteArray,
    ) {
        private val envelopeBytes: ByteArray = envelope.copyOf()

        fun copyEnvelope(): ByteArray = envelopeBytes.copyOf()
    }

    /**
     * Atomically advances `pair_state` from [expectedGeneration] and
     * [expectedSealed] to [nextSealed] with generation plus one, and inserts
     * the coupled immutable `outbox` row for [clientMessageId] carrying
     * [envelope] and its digests.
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
     * whether an operation must be recovered. Never assume rollback or
     * re-encrypt a committed outbox record.
     */
    fun commit(
        database: SQLiteDatabase,
        expectedScopeDigest: String,
        expectedGeneration: Long,
        expectedSealed: ByteArray,
        clientMessageId: String,
        nextSealed: ByteArray,
        envelope: ByteArray,
    ) = guarded {
        if (database.inTransaction()) fail()
        requireScopeDigest(expectedScopeDigest)
        if (expectedGeneration <= 0L || expectedGeneration >= Long.MAX_VALUE) fail()
        val canonicalClientMessageId =
            DeviceIdentityCrypto.requireCanonicalUuid(clientMessageId, "client message ID")
        requireBytes(expectedSealed, 1, MAX_SEALED_STATE_BYTES)
        requireBytes(nextSealed, 1, MAX_SEALED_STATE_BYTES)
        requireBytes(envelope, 1, MAX_OUTBOX_ENVELOPE_BYTES)

        val expectedCopy = expectedSealed.copyOf()
        val nextCopy = nextSealed.copyOf()
        val envelopeCopy = envelope.copyOf()
        try {
            if (nextCopy.contentEquals(expectedCopy)) fail()
            val expectedDigest = DeviceIdentityCrypto.sha256Hex(expectedCopy)
            val nextDigest = DeviceIdentityCrypto.sha256Hex(nextCopy)
            val envelopeDigest = DeviceIdentityCrypto.sha256Hex(envelopeCopy)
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
                insertOutbox(
                    database = database,
                    clientMessageId = canonicalClientMessageId,
                    generation = nextGeneration,
                    stateDigest = nextDigest,
                    envelopeDigest = envelopeDigest,
                    envelope = envelopeCopy,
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
                    throw PairStateJournalOutboxUncertainCommitException()
                }
            }
        } finally {
            expectedCopy.fill(0)
            nextCopy.fill(0)
            envelopeCopy.fill(0)
        }
    }

    /**
     * Reads the committed-state outbox record for [clientMessageId] inside a
     * separate nonnested transaction owned by this method. Validates the schema and current
     * [PairStateJournalRows.readState] first, then uses a bounded bound-ID
     * query expecting zero or one row. The row must carry a canonical UUID and
     * digests, a positive generation no greater than the current state
     * generation, a state digest matching the current state when the
     * generation is current, and an exact envelope digest. Returns null when
     * absent or a copy-protected [OutboxRecord] when present.
     *
     * Rejects a nested transaction and returns only after its own transaction
     * ends successfully. Callers must still retain ownership and validate the
     * actual cryptographic envelope and anchor before releasing or sending it.
     */
    fun readCommitted(
        database: SQLiteDatabase,
        expectedScopeDigest: String,
        clientMessageId: String,
    ): OutboxRecord? = guarded {
        if (database.inTransaction()) fail()
        requireScopeDigest(expectedScopeDigest)
        val canonicalClientMessageId =
            DeviceIdentityCrypto.requireCanonicalUuid(clientMessageId, "client message ID")
        database.beginTransaction()
        try {
            val result = readCommittedRow(database, expectedScopeDigest, canonicalClientMessageId)
            database.setTransactionSuccessful()
            result
        } finally {
            database.endTransaction()
        }
    }

    private fun readCommittedRow(
        database: SQLiteDatabase,
        expectedScopeDigest: String,
        canonicalClientMessageId: String,
    ): OutboxRecord? {
        val current = PairStateJournalRows.readState(database, expectedScopeDigest)
        return database.rawQuery(
            READ_OUTBOX_SQL,
            arrayOf(canonicalClientMessageId),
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
            val storedClientMessageId = cursor.getString(0) ?: fail()
            if (storedClientMessageId != canonicalClientMessageId) fail()
            val generation = cursor.getLong(1)
            if (generation <= 0L || generation > current.generation) fail()
            val stateDigest = cursor.getString(2) ?: fail()
            requireDigest(stateDigest)
            if (generation == current.generation && stateDigest != current.sealedDigest) fail()
            val envelopeDigest = cursor.getString(3) ?: fail()
            requireDigest(envelopeDigest)
            val envelope = cursor.getBlob(4) ?: fail()
            try {
                if (envelope.size !in 1..MAX_OUTBOX_ENVELOPE_BYTES) fail()
                if (DeviceIdentityCrypto.sha256Hex(envelope) != envelopeDigest) fail()
                if (cursor.moveToNext()) fail()
                OutboxRecord(
                    clientMessageId = storedClientMessageId,
                    generation = generation,
                    stateDigest = stateDigest,
                    envelopeDigest = envelopeDigest,
                    envelope = envelope,
                )
            } finally {
                envelope.fill(0)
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

    private fun insertOutbox(
        database: SQLiteDatabase,
        clientMessageId: String,
        generation: Long,
        stateDigest: String,
        envelopeDigest: String,
        envelope: ByteArray,
    ) {
        database.compileStatement(INSERT_OUTBOX_SQL).use { statement ->
            statement.bindString(1, clientMessageId)
            statement.bindLong(2, generation)
            statement.bindString(3, stateDigest)
            statement.bindString(4, envelopeDigest)
            statement.bindBlob(5, envelope)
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
        } catch (e: PairStateJournalOutboxException) {
            throw e
        } catch (_: Exception) {
            fail()
        }

    private fun fail(): Nothing = throw PairStateJournalOutboxException()
}
