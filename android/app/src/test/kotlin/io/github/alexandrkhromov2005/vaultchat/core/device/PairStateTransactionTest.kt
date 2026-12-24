package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import androidx.test.core.app.ApplicationProvider
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode

private const val PAIR_SCHEMA_VERSION = 1
private const val MAX_SEALED_STATE_BYTES = 1024 * 1024
private const val MAX_OUTBOX_ENVELOPE_BYTES = 64 * 1024
private const val MAX_INBOX_SEALED_BYTES = 1024 * 1024
private const val MAX_OUTBOX_ROWS_PER_PAIR = 16
private const val MAX_INBOX_ROWS_PER_PAIR = 16
private const val MAX_SQLITE_GENERATION = Long.MAX_VALUE

private val EXPECTED_SCHEMA_OBJECTS = setOf(
    "table:pair_state",
    "table:outbox",
    "table:inbox",
    "trigger:pair_state_scope_immutable",
    "trigger:pair_state_generation_guard",
    "trigger:pair_state_no_delete",
    "trigger:outbox_count_guard",
    "trigger:inbox_count_guard",
    "trigger:outbox_no_update",
    "trigger:inbox_no_update",
)

private class PairStateRejected(cause: Throwable? = null) : Exception("pair state rejected", cause)

private class ForcedFailure : RuntimeException("forced failure")

private data class PairScope(
    val server: String,
    val account: String,
    val device: String,
    val room: String,
    val group: String,
) {
    fun validated(): PairScope =
        try {
            PairScope(
                server = DeviceIdentityCrypto.requireCanonicalServer(server),
                account = DeviceIdentityCrypto.requireCanonicalUuid(account, "account ID"),
                device = DeviceIdentityCrypto.requireCanonicalUuid(device, "device ID"),
                room = DeviceIdentityCrypto.requireCanonicalUuid(room, "room ID"),
                group = DeviceIdentityCrypto.requireCanonicalUuid(group, "group ID"),
            )
        } catch (_: IllegalArgumentException) {
            reject()
        }
}

private data class StoredState(
    val scope: PairScope,
    val generation: Long,
    val sealedDigest: String,
    val sealed: ByteArray,
)

private data class StoredOutbox(
    val clientMessageId: String,
    val generation: Long,
    val stateDigest: String,
    val envelopeDigest: String,
    val envelope: ByteArray,
)

private data class StoredInbox(
    val recordId: String,
    val generation: Long,
    val stateDigest: String,
    val recordDigest: String,
    val sealed: ByteArray,
)

private data class CommitResult(
    val state: StoredState,
    val outbox: StoredOutbox? = null,
    val inbox: StoredInbox? = null,
    val replayed: Boolean = false,
)

private fun reject(cause: Throwable? = null): Nothing = throw PairStateRejected(cause)

private fun requireGeneration(generation: Long) {
    if (generation <= 0L) reject()
}

private fun requireDigest(digest: String) {
    if (digest.length != 64 || digest.any { it !in '0'..'9' && it !in 'a'..'f' }) reject()
}

private fun requireLength(value: ByteArray, min: Int, max: Int) {
    if (value.size !in min..max) reject()
}

private fun requireFixtureId(value: String, label: String) {
    try {
        DeviceIdentityCrypto.requireCanonicalUuid(value, label)
    } catch (_: IllegalArgumentException) {
        reject()
    }
}

private fun <T> guardedUnit(block: () -> T): T =
    try {
        block()
    } catch (e: PairStateRejected) {
        throw e
    } catch (e: ForcedFailure) {
        throw e
    } catch (e: Exception) {
        reject(e)
    }

// Test-only, non-nested transaction: endTransaction must return without error
// before the candidate result is exposed. Uncertain commit failures need
// a separately designed reopen/idempotency protocol for actual production.
private fun <T> committedTransaction(database: SQLiteDatabase, block: () -> T): T {
    check(!database.inTransaction())
    database.beginTransaction()
    return try {
        val result = block()
        database.setTransactionSuccessful()
        result
    } finally {
        database.endTransaction()
    }
}

private class PairStateStore(
    internal val file: File,
    scope: PairScope,
) {
    private val scope: PairScope = scope.validated()

    fun initialize(initialSealed: ByteArray, initialGeneration: Long = 1L) {
        guardedUnit {
            requireGeneration(initialGeneration)
            requireLength(initialSealed, 1, MAX_SEALED_STATE_BYTES)
            if (file.exists()) reject()
            val parent = file.parentFile ?: reject()
            if (!parent.isDirectory && !parent.mkdirs()) reject()
            val digest = DeviceIdentityCrypto.sha256Hex(initialSealed)
            val database = open(create = true)
            database.useDatabase { db ->
                inTransaction(db) {
                    createSchema(db)
                    validateSchema(db)
                    db.compileStatement(
                        "INSERT INTO pair_state " +
                            "(id, server, account, device, room, group_id, generation, sealed_digest, sealed) " +
                            "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ).use { statement ->
                        statement.bindString(1, scope.server)
                        statement.bindString(2, scope.account)
                        statement.bindString(3, scope.device)
                        statement.bindString(4, scope.room)
                        statement.bindString(5, scope.group)
                        statement.bindLong(6, initialGeneration)
                        statement.bindString(7, digest)
                        statement.bindBlob(8, initialSealed)
                        if (statement.executeInsert() == -1L) reject()
                    }
                    validateStoredState(db)
                }
            }
        }
    }

    fun readState(): StoredState = guardedUnit {
        val database = open(create = false)
        database.useDatabase { db -> readStateRow(db) }
    }

    fun readOutbox(clientMessageId: String): StoredOutbox? = guardedUnit {
        requireFixtureId(clientMessageId, "client message ID")
        val database = open(create = false)
        database.useDatabase { db -> findOutbox(db, clientMessageId) }
    }

    fun readInbox(recordId: String): StoredInbox? = guardedUnit {
        requireFixtureId(recordId, "inbox record ID")
        val database = open(create = false)
        database.useDatabase { db -> findInbox(db, recordId) }
    }

    fun outboxCount(): Long = guardedUnit {
        val database = open(create = false)
        database.useDatabase { db -> outboxCount(db) }
    }

    fun inboxCount(): Long = guardedUnit {
        val database = open(create = false)
        database.useDatabase { db -> inboxCount(db) }
    }

    fun commitOutbox(
        expectedGeneration: Long,
        expectedSealedDigest: String? = null,
        expectedSealed: ByteArray? = null,
        clientMessageId: String,
        newSealed: ByteArray,
        envelope: ByteArray,
        afterStateWrite: () -> Unit = {},
        afterCoupledWrite: () -> Unit = {},
    ): CommitResult = guardedUnit {
        requireGeneration(expectedGeneration)
        if (expectedGeneration == MAX_SQLITE_GENERATION) reject()
        requireFixtureId(clientMessageId, "client message ID")
        requireLength(newSealed, 1, MAX_SEALED_STATE_BYTES)
        requireLength(envelope, 1, MAX_OUTBOX_ENVELOPE_BYTES)
        val expectedDigest: String
        val expectedExact: ByteArray?
        if (expectedSealed != null) {
            if (expectedSealedDigest != null) reject()
            requireLength(expectedSealed, 1, MAX_SEALED_STATE_BYTES)
            expectedDigest = DeviceIdentityCrypto.sha256Hex(expectedSealed)
            expectedExact = expectedSealed.copyOf()
        } else {
            val digest = expectedSealedDigest ?: reject()
            requireDigest(digest)
            expectedDigest = digest
            expectedExact = null
        }
        val newDigest = DeviceIdentityCrypto.sha256Hex(newSealed)
        val envelopeDigest = DeviceIdentityCrypto.sha256Hex(envelope)
        val database = open(create = false)
        database.useDatabase { db ->
            inTransaction(db) {
                val current = readStateRow(db)
                val existing = findOutbox(db, clientMessageId)
                if (existing != null) {
                    if (!existing.envelope.contentEquals(envelope) ||
                        existing.envelopeDigest != envelopeDigest ||
                        existing.stateDigest != newDigest
                    ) {
                        reject()
                    }
                    CommitResult(
                        state = current,
                        outbox = existing,
                        replayed = true,
                    )
                } else {
                    if (outboxCount(db) >= MAX_OUTBOX_ROWS_PER_PAIR) reject()
                    val updated = updateState(
                        database = db,
                        expectedGeneration = expectedGeneration,
                        expectedDigest = expectedDigest,
                        expectedExact = expectedExact,
                        newSealed = newSealed,
                        newDigest = newDigest,
                    )
                    if (updated != 1) reject()
                    afterStateWrite()
                    insertOutbox(
                        database = db,
                        clientMessageId = clientMessageId,
                        generation = expectedGeneration + 1,
                        stateDigest = newDigest,
                        envelopeDigest = envelopeDigest,
                        envelope = envelope,
                    )
                    afterCoupledWrite()
                    CommitResult(
                        state = StoredState(
                            scope = current.scope,
                            generation = expectedGeneration + 1,
                            sealedDigest = newDigest,
                            sealed = newSealed.copyOf(),
                        ),
                        outbox = StoredOutbox(
                            clientMessageId = clientMessageId,
                            generation = expectedGeneration + 1,
                            stateDigest = newDigest,
                            envelopeDigest = envelopeDigest,
                            envelope = envelope.copyOf(),
                        ),
                    )
                }
            }
        }
    }

    fun commitInbox(
        expectedGeneration: Long,
        expectedSealedDigest: String? = null,
        expectedSealed: ByteArray? = null,
        recordId: String,
        newSealed: ByteArray,
        inboxSealed: ByteArray,
        afterStateWrite: () -> Unit = {},
        afterCoupledWrite: () -> Unit = {},
    ): CommitResult = guardedUnit {
        requireGeneration(expectedGeneration)
        if (expectedGeneration == MAX_SQLITE_GENERATION) reject()
        requireFixtureId(recordId, "inbox record ID")
        requireLength(newSealed, 1, MAX_SEALED_STATE_BYTES)
        requireLength(inboxSealed, 1, MAX_INBOX_SEALED_BYTES)
        val expectedDigest: String
        val expectedExact: ByteArray?
        if (expectedSealed != null) {
            if (expectedSealedDigest != null) reject()
            requireLength(expectedSealed, 1, MAX_SEALED_STATE_BYTES)
            expectedDigest = DeviceIdentityCrypto.sha256Hex(expectedSealed)
            expectedExact = expectedSealed.copyOf()
        } else {
            val digest = expectedSealedDigest ?: reject()
            requireDigest(digest)
            expectedDigest = digest
            expectedExact = null
        }
        val newDigest = DeviceIdentityCrypto.sha256Hex(newSealed)
        val recordDigest = DeviceIdentityCrypto.sha256Hex(inboxSealed)
        val database = open(create = false)
        database.useDatabase { db ->
            inTransaction(db) {
                val current = readStateRow(db)
                val existing = findInbox(db, recordId)
                if (existing != null) {
                    if (!existing.sealed.contentEquals(inboxSealed) ||
                        existing.recordDigest != recordDigest ||
                        existing.stateDigest != newDigest
                    ) {
                        reject()
                    }
                    CommitResult(
                        state = current,
                        inbox = existing,
                        replayed = true,
                    )
                } else {
                    if (inboxCount(db) >= MAX_INBOX_ROWS_PER_PAIR) reject()
                    val updated = updateState(
                        database = db,
                        expectedGeneration = expectedGeneration,
                        expectedDigest = expectedDigest,
                        expectedExact = expectedExact,
                        newSealed = newSealed,
                        newDigest = newDigest,
                    )
                    if (updated != 1) reject()
                    afterStateWrite()
                    insertInbox(
                        database = db,
                        recordId = recordId,
                        generation = expectedGeneration + 1,
                        stateDigest = newDigest,
                        recordDigest = recordDigest,
                        sealed = inboxSealed,
                    )
                    afterCoupledWrite()
                    CommitResult(
                        state = StoredState(
                            scope = current.scope,
                            generation = expectedGeneration + 1,
                            sealedDigest = newDigest,
                            sealed = newSealed.copyOf(),
                        ),
                        inbox = StoredInbox(
                            recordId = recordId,
                            generation = expectedGeneration + 1,
                            stateDigest = newDigest,
                            recordDigest = recordDigest,
                            sealed = inboxSealed.copyOf(),
                        ),
                    )
                }
            }
        }
    }

    private fun open(create: Boolean): SQLiteDatabase {
        if (create) {
            if (file.exists()) reject()
        } else if (!file.isFile) {
            reject()
        }
        // This experiment intentionally disallows WAL; residual sidecars mean
        // the fixture is not in the agreed mode. Real-device policy is separate.
        if (File(file.path + "-wal").exists() || File(file.path + "-shm").exists()) reject()
        val flags = if (create) {
            SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.CREATE_IF_NECESSARY
        } else {
            SQLiteDatabase.OPEN_READWRITE
        }
        val database = try {
            SQLiteDatabase.openDatabase(file.path, null, flags)
        } catch (_: Exception) {
            reject()
        }
        return try {
            configure(database)
            if (!create) {
                validateSchema(database)
                validateStoredState(database)
            }
            database
        } catch (e: Exception) {
            try {
                database.close()
            } catch (_: Exception) {
                // Preserve the rejection cause.
            }
            if (e is PairStateRejected) throw e
            reject(e)
        }
    }

    private fun configure(database: SQLiteDatabase) {
        if (pragmaInt(database, "PRAGMA busy_timeout = 5000") != 5000) reject()
        val current = pragmaString(database, "PRAGMA journal_mode") ?: reject()
        if (current.equals("wal", ignoreCase = true)) reject()
        if (!current.equals("delete", ignoreCase = true)) {
            val mode = pragmaString(database, "PRAGMA journal_mode = DELETE") ?: reject()
            if (!mode.equals("delete", ignoreCase = true)) reject()
        }
        database.execSQL("PRAGMA synchronous = FULL")
        if (pragmaInt(database, "PRAGMA synchronous") != 2) reject()
        database.execSQL("PRAGMA foreign_keys = ON")
        if (pragmaInt(database, "PRAGMA foreign_keys") != 1) reject()
    }

    private fun createSchema(database: SQLiteDatabase) {
        database.execSQL(
            "CREATE TABLE pair_state (" +
                "id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1), " +
                "server TEXT NOT NULL CHECK(length(server) BETWEEN 1 AND 512), " +
                "account TEXT NOT NULL CHECK(length(account) = 36), " +
                "device TEXT NOT NULL CHECK(length(device) = 36), " +
                "room TEXT NOT NULL CHECK(length(room) = 36), " +
                "group_id TEXT NOT NULL CHECK(length(group_id) = 36), " +
                "generation INTEGER NOT NULL CHECK(generation > 0), " +
                "sealed_digest TEXT NOT NULL " +
                "CHECK(length(sealed_digest) = 64 AND sealed_digest NOT GLOB '*[^0-9a-f]*'), " +
                "sealed BLOB NOT NULL " +
                "CHECK(typeof(sealed) = 'blob' AND length(sealed) BETWEEN 1 AND $MAX_SEALED_STATE_BYTES))",
        )
        database.execSQL(
            "CREATE TABLE outbox (" +
                "pair_id INTEGER NOT NULL CHECK(pair_id = 1) REFERENCES pair_state(id), " +
                "client_message_id TEXT NOT NULL " +
                "CHECK(length(client_message_id) = 36 AND client_message_id NOT GLOB '*[^0-9a-f-]*'), " +
                "generation INTEGER NOT NULL CHECK(generation > 0), " +
                "state_digest TEXT NOT NULL " +
                "CHECK(length(state_digest) = 64 AND state_digest NOT GLOB '*[^0-9a-f]*'), " +
                "envelope_digest TEXT NOT NULL " +
                "CHECK(length(envelope_digest) = 64 AND envelope_digest NOT GLOB '*[^0-9a-f]*'), " +
                "envelope BLOB NOT NULL " +
                "CHECK(typeof(envelope) = 'blob' AND length(envelope) BETWEEN 1 AND $MAX_OUTBOX_ENVELOPE_BYTES), " +
                "PRIMARY KEY(pair_id, client_message_id))",
        )
        database.execSQL(
            "CREATE TABLE inbox (" +
                "pair_id INTEGER NOT NULL CHECK(pair_id = 1) REFERENCES pair_state(id), " +
                "record_id TEXT NOT NULL " +
                "CHECK(length(record_id) = 36 AND record_id NOT GLOB '*[^0-9a-f-]*'), " +
                "generation INTEGER NOT NULL CHECK(generation > 0), " +
                "state_digest TEXT NOT NULL " +
                "CHECK(length(state_digest) = 64 AND state_digest NOT GLOB '*[^0-9a-f]*'), " +
                "record_digest TEXT NOT NULL " +
                "CHECK(length(record_digest) = 64 AND record_digest NOT GLOB '*[^0-9a-f]*'), " +
                "sealed BLOB NOT NULL " +
                "CHECK(typeof(sealed) = 'blob' AND length(sealed) BETWEEN 1 AND $MAX_INBOX_SEALED_BYTES), " +
                "PRIMARY KEY(pair_id, record_id))",
        )
        database.execSQL(
            "CREATE TRIGGER pair_state_scope_immutable BEFORE UPDATE ON pair_state " +
                "WHEN NEW.id <> OLD.id OR NEW.server <> OLD.server OR NEW.account <> OLD.account " +
                "OR NEW.device <> OLD.device OR NEW.room <> OLD.room OR NEW.group_id <> OLD.group_id " +
                "BEGIN SELECT RAISE(ABORT, 'immutable pair scope'); END",
        )
        database.execSQL(
            "CREATE TRIGGER pair_state_generation_guard BEFORE UPDATE ON pair_state " +
                "WHEN NEW.generation <> OLD.generation + 1 OR OLD.generation = $MAX_SQLITE_GENERATION " +
                "BEGIN SELECT RAISE(ABORT, 'non-monotonic generation'); END",
        )
        database.execSQL(
            "CREATE TRIGGER pair_state_no_delete BEFORE DELETE ON pair_state " +
                "BEGIN SELECT RAISE(ABORT, 'immutable pair row'); END",
        )
        database.execSQL(
            "CREATE TRIGGER outbox_count_guard BEFORE INSERT ON outbox " +
                "WHEN (SELECT COUNT(*) FROM outbox WHERE pair_id = NEW.pair_id) >= $MAX_OUTBOX_ROWS_PER_PAIR " +
                "BEGIN SELECT RAISE(ABORT, 'outbox cap'); END",
        )
        database.execSQL(
            "CREATE TRIGGER inbox_count_guard BEFORE INSERT ON inbox " +
                "WHEN (SELECT COUNT(*) FROM inbox WHERE pair_id = NEW.pair_id) >= $MAX_INBOX_ROWS_PER_PAIR " +
                "BEGIN SELECT RAISE(ABORT, 'inbox cap'); END",
        )
        database.execSQL(
            "CREATE TRIGGER outbox_no_update BEFORE UPDATE ON outbox " +
                "BEGIN SELECT RAISE(ABORT, 'immutable outbox row'); END",
        )
        database.execSQL(
            "CREATE TRIGGER inbox_no_update BEFORE UPDATE ON inbox " +
                "BEGIN SELECT RAISE(ABORT, 'immutable inbox row'); END",
        )
        database.execSQL("PRAGMA user_version = $PAIR_SCHEMA_VERSION")
    }

    private fun validateSchema(database: SQLiteDatabase) {
        if (pragmaInt(database, "PRAGMA user_version") != PAIR_SCHEMA_VERSION) reject()
        val objects = mutableSetOf<String>()
        database.rawQuery(
            "SELECT type, name FROM sqlite_master " +
                "WHERE type IN ('table', 'trigger') AND name NOT LIKE 'sqlite_%' " +
                "AND name <> 'android_metadata'",
            null,
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val type = cursor.getString(0) ?: reject()
                val name = cursor.getString(1) ?: reject()
                objects += "$type:$name"
            }
        }
        if (objects != EXPECTED_SCHEMA_OBJECTS) reject()
    }

    private fun validateStoredState(database: SQLiteDatabase) {
        readStateRow(database)
    }

    private fun readStateRow(database: SQLiteDatabase): StoredState {
        return database.rawQuery(
            "SELECT server, account, device, room, group_id, generation, sealed_digest, sealed " +
                "FROM pair_state WHERE id = 1",
            null,
        ).use { cursor ->
            if (!cursor.moveToFirst() ||
                cursor.getType(0) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(1) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(2) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(3) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(4) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(5) != Cursor.FIELD_TYPE_INTEGER ||
                cursor.getType(6) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(7) != Cursor.FIELD_TYPE_BLOB
            ) {
                reject()
            }
            val storedScope = PairScope(
                server = cursor.getString(0) ?: reject(),
                account = cursor.getString(1) ?: reject(),
                device = cursor.getString(2) ?: reject(),
                room = cursor.getString(3) ?: reject(),
                group = cursor.getString(4) ?: reject(),
            )
            if (storedScope != scope) reject()
            val generation = cursor.getLong(5)
            requireGeneration(generation)
            val digest = cursor.getString(6) ?: reject()
            requireDigest(digest)
            val sealed = cursor.getBlob(7) ?: reject()
            requireLength(sealed, 1, MAX_SEALED_STATE_BYTES)
            if (DeviceIdentityCrypto.sha256Hex(sealed) != digest) reject()
            if (cursor.moveToNext()) reject()
            return StoredState(storedScope, generation, digest, sealed)
        }
    }

    private fun findOutbox(database: SQLiteDatabase, clientMessageId: String): StoredOutbox? {
        return database.rawQuery(
            "SELECT client_message_id, generation, state_digest, envelope_digest, envelope " +
                "FROM outbox WHERE pair_id = 1 AND client_message_id = ?",
            arrayOf(clientMessageId),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            if (cursor.getType(0) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(1) != Cursor.FIELD_TYPE_INTEGER ||
                cursor.getType(2) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(3) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(4) != Cursor.FIELD_TYPE_BLOB
            ) {
                reject()
            }
            val id = cursor.getString(0) ?: reject()
            val generation = cursor.getLong(1)
            val stateDigest = cursor.getString(2) ?: reject()
            val envelopeDigest = cursor.getString(3) ?: reject()
            val envelope = cursor.getBlob(4) ?: reject()
            if (id != clientMessageId) reject()
            requireGeneration(generation)
            requireDigest(stateDigest)
            requireDigest(envelopeDigest)
            requireLength(envelope, 1, MAX_OUTBOX_ENVELOPE_BYTES)
            if (DeviceIdentityCrypto.sha256Hex(envelope) != envelopeDigest) reject()
            if (cursor.moveToNext()) reject()
            return StoredOutbox(id, generation, stateDigest, envelopeDigest, envelope)
        }
    }

    private fun findInbox(database: SQLiteDatabase, recordId: String): StoredInbox? {
        return database.rawQuery(
            "SELECT record_id, generation, state_digest, record_digest, sealed " +
                "FROM inbox WHERE pair_id = 1 AND record_id = ?",
            arrayOf(recordId),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            if (cursor.getType(0) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(1) != Cursor.FIELD_TYPE_INTEGER ||
                cursor.getType(2) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(3) != Cursor.FIELD_TYPE_STRING ||
                cursor.getType(4) != Cursor.FIELD_TYPE_BLOB
            ) {
                reject()
            }
            val id = cursor.getString(0) ?: reject()
            val generation = cursor.getLong(1)
            val stateDigest = cursor.getString(2) ?: reject()
            val recordDigest = cursor.getString(3) ?: reject()
            val sealed = cursor.getBlob(4) ?: reject()
            if (id != recordId) reject()
            requireGeneration(generation)
            requireDigest(stateDigest)
            requireDigest(recordDigest)
            requireLength(sealed, 1, MAX_INBOX_SEALED_BYTES)
            if (DeviceIdentityCrypto.sha256Hex(sealed) != recordDigest) reject()
            if (cursor.moveToNext()) reject()
            return StoredInbox(id, generation, stateDigest, recordDigest, sealed)
        }
    }

    private fun updateState(
        database: SQLiteDatabase,
        expectedGeneration: Long,
        expectedDigest: String,
        expectedExact: ByteArray?,
        newSealed: ByteArray,
        newDigest: String,
    ): Int {
        val exactClause = if (expectedExact != null) " AND sealed = ?" else ""
        val sql = "UPDATE pair_state SET generation = generation + 1, sealed = ?, sealed_digest = ? " +
            "WHERE id = 1 AND server = ? AND account = ? AND device = ? AND room = ? AND group_id = ? " +
            "AND generation = ? AND sealed_digest = ?$exactClause AND generation < $MAX_SQLITE_GENERATION"
        return database.compileStatement(sql).use { statement ->
            statement.bindBlob(1, newSealed)
            statement.bindString(2, newDigest)
            statement.bindString(3, scope.server)
            statement.bindString(4, scope.account)
            statement.bindString(5, scope.device)
            statement.bindString(6, scope.room)
            statement.bindString(7, scope.group)
            statement.bindLong(8, expectedGeneration)
            statement.bindString(9, expectedDigest)
            if (expectedExact != null) statement.bindBlob(10, expectedExact)
            statement.executeUpdateDelete()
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
        database.compileStatement(
            "INSERT INTO outbox " +
                "(pair_id, client_message_id, generation, state_digest, envelope_digest, envelope) " +
                "VALUES (1, ?, ?, ?, ?, ?)",
        ).use { statement ->
            statement.bindString(1, clientMessageId)
            statement.bindLong(2, generation)
            statement.bindString(3, stateDigest)
            statement.bindString(4, envelopeDigest)
            statement.bindBlob(5, envelope)
            if (statement.executeInsert() == -1L) reject()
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
        database.compileStatement(
            "INSERT INTO inbox (pair_id, record_id, generation, state_digest, record_digest, sealed) " +
                "VALUES (1, ?, ?, ?, ?, ?)",
        ).use { statement ->
            statement.bindString(1, recordId)
            statement.bindLong(2, generation)
            statement.bindString(3, stateDigest)
            statement.bindString(4, recordDigest)
            statement.bindBlob(5, sealed)
            if (statement.executeInsert() == -1L) reject()
        }
    }

    private fun outboxCount(database: SQLiteDatabase): Long =
        database.rawQuery("SELECT COUNT(*) FROM outbox WHERE pair_id = 1", null).use { cursor ->
            if (!cursor.moveToFirst()) reject()
            cursor.getLong(0)
        }

    private fun inboxCount(database: SQLiteDatabase): Long =
        database.rawQuery("SELECT COUNT(*) FROM inbox WHERE pair_id = 1", null).use { cursor ->
            if (!cursor.moveToFirst()) reject()
            cursor.getLong(0)
        }

    private fun <T> inTransaction(database: SQLiteDatabase, block: () -> T): T =
        committedTransaction(database, block)

    private inline fun <T> SQLiteDatabase.useDatabase(block: (SQLiteDatabase) -> T): T {
        var completed = false
        try {
            val result = block(this)
            completed = true
            return result
        } finally {
            try {
                close()
            } catch (e: Exception) {
                if (completed) throw e
            }
        }
    }

    private fun pragmaString(database: SQLiteDatabase, sql: String): String? =
        database.rawQuery(sql, null).use { cursor ->
            if (cursor.moveToFirst() && !cursor.isNull(0)) cursor.getString(0) else null
        }

    private fun pragmaInt(database: SQLiteDatabase, sql: String): Int? =
        database.rawQuery(sql, null).use { cursor ->
            if (cursor.moveToFirst() && !cursor.isNull(0)) cursor.getInt(0) else null
        }
}

/**
 * Test-only platform contract harness. It does not prove process death or fsync
 * under real Android, cross-process owner locks, cryptographic codec behavior,
 * or whole-device rollback; it is not a claim that native implementation is ready.
 */
@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairStateTransactionTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val root = File(context.noBackupFilesDir, "pair-state-transaction-test-${System.nanoTime()}")
    private val scope = PairScope(
        server = "https://vault.example",
        account = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        device = "33333333-3333-4333-8333-333333333333",
        room = "55555555-5555-4555-8555-555555555555",
        group = "66666666-6666-4666-8666-666666666666",
    )

    @After
    fun tearDown() {
        root.deleteRecursively()
    }

    private fun store(name: String = "pair-state.sqlite") = PairStateStore(File(root, name), scope)

    private fun fixtureId(n: Int): String = n.toString(16).padStart(8, '0') +
        "-0000-4000-8000-" + n.toString(16).padStart(12, '0')

    private fun opaque(tag: Int, size: Int = 64): ByteArray =
        ByteArray(size) { index -> ((tag * 37 + index * 11 + (index ushr 8)) and 0xff).toByte() }

    private fun sha(bytes: ByteArray): String = DeviceIdentityCrypto.sha256Hex(bytes)

    private fun PairStateStore.outbox(
        generation: Long,
        id: Int,
        state: ByteArray,
        envelope: ByteArray,
        expectedDigest: String? = null,
        expectedState: ByteArray? = null,
        afterState: () -> Unit = {},
        afterCoupled: () -> Unit = {},
    ): CommitResult = commitOutbox(
        expectedGeneration = generation,
        expectedSealedDigest = expectedDigest,
        expectedSealed = expectedState,
        clientMessageId = fixtureId(id),
        newSealed = state,
        envelope = envelope,
        afterStateWrite = afterState,
        afterCoupledWrite = afterCoupled,
    )

    private fun PairStateStore.inbox(
        generation: Long,
        id: Int,
        state: ByteArray,
        sealed: ByteArray,
        expectedDigest: String? = null,
        expectedState: ByteArray? = null,
        afterState: () -> Unit = {},
        afterCoupled: () -> Unit = {},
    ): CommitResult = commitInbox(
        expectedGeneration = generation,
        expectedSealedDigest = expectedDigest,
        expectedSealed = expectedState,
        recordId = fixtureId(id),
        newSealed = state,
        inboxSealed = sealed,
        afterStateWrite = afterState,
        afterCoupledWrite = afterCoupled,
    )

    private fun assertState(store: PairStateStore, generation: Long, sealed: ByteArray) {
        val state = store.readState()
        assertEquals(scope, state.scope)
        assertEquals(generation, state.generation)
        assertEquals(sha(sealed), state.sealedDigest)
        assertArrayEquals(sealed, state.sealed)
    }

    private fun expectRejected(block: () -> Unit) {
        try {
            block()
        } catch (_: PairStateRejected) {
            return
        }
        fail("expected PairStateRejected")
    }

    private fun expectForced(block: () -> Unit) {
        try {
            block()
        } catch (_: ForcedFailure) {
            return
        }
        fail("expected ForcedFailure")
    }

    private data class Attempt(val id: String, val state: ByteArray, val envelope: ByteArray)

    @Test
    fun successReopenAndLostResponseRetryReadExactStoredBytes() {
        val store = store()
        val initial = opaque(1)
        store.initialize(initial)
        assertEquals(
            context.noBackupFilesDir.canonicalFile,
            store.file.parentFile.parentFile.canonicalFile,
        )
        val next = opaque(2, 96)
        val envelope = opaque(3, 128)
        val committed = store.outbox(1L, 1, next, envelope, expectedState = initial)
        assertFalse(committed.replayed)
        assertEquals(2L, committed.state.generation)
        assertArrayEquals(next, committed.state.sealed)
        assertArrayEquals(envelope, committed.outbox!!.envelope)

        val reopened = store()
        assertState(reopened, 2L, next)
        val stored = reopened.readOutbox(fixtureId(1))!!
        assertEquals(2L, stored.generation)
        assertEquals(sha(next), stored.stateDigest)
        assertEquals(sha(envelope), stored.envelopeDigest)
        assertArrayEquals(envelope, stored.envelope)

        val retry = reopened.outbox(1L, 1, next, envelope, expectedState = initial)
        assertTrue(retry.replayed)
        assertEquals(2L, retry.state.generation)
        assertArrayEquals(next, retry.state.sealed)
        assertArrayEquals(envelope, retry.outbox!!.envelope)
        assertState(reopened, 2L, next)
        assertEquals(1L, reopened.outboxCount())
        assertFalse(File(store.file.path + "-wal").exists())
        assertFalse(File(store.file.path + "-shm").exists())
        assertFalse(File(store.file.path + "-journal").exists())
    }

    @Test
    fun forcedFailureAfterEachWriteRollsBackStateAndCoupledRow() {
        val store = store()
        val initial = opaque(10)
        store.initialize(initial)
        val expected = sha(initial)
        val next = opaque(11)
        val envelope = opaque(12)
        val id = fixtureId(1)

        expectForced {
            store.outbox(
                1L,
                1,
                next,
                envelope,
                expectedDigest = expected,
                afterState = { throw ForcedFailure() },
            )
        }
        assertState(store, 1L, initial)
        assertEquals(0L, store.outboxCount())
        assertNull(store.readOutbox(id))

        expectForced {
            store.outbox(
                1L,
                1,
                next,
                envelope,
                expectedDigest = expected,
                afterCoupled = { throw ForcedFailure() },
            )
        }
        assertState(store, 1L, initial)
        assertEquals(0L, store.outboxCount())
        assertNull(store.readOutbox(id))

        val committed = store.outbox(1L, 1, next, envelope, expectedDigest = expected)
        assertEquals(2L, committed.state.generation)
        assertArrayEquals(envelope, store.readOutbox(id)!!.envelope)
        assertFalse(File(store.file.path + "-journal").exists())
    }

    @Test
    fun staleCasWrongScopeAndDuplicateIdFailClosedWithoutMutation() {
        val store = store()
        val initial = opaque(20)
        store.initialize(initial)
        val next = opaque(21)
        val envelope = opaque(22)
        store.outbox(1L, 1, next, envelope, expectedDigest = sha(initial))
        assertState(store, 2L, next)
        assertEquals(1L, store.outboxCount())

        expectRejected { store.outbox(2L, 2, opaque(23), opaque(24), expectedDigest = sha(initial)) }
        expectRejected { store.outbox(1L, 2, opaque(23), opaque(24), expectedDigest = sha(initial)) }
        expectRejected { store.outbox(2L, 2, opaque(23), opaque(24), expectedState = initial) }
        assertState(store, 2L, next)
        assertEquals(1L, store.outboxCount())

        expectRejected { store.outbox(1L, 1, next, opaque(25), expectedDigest = sha(initial)) }
        expectRejected { store.outbox(1L, 1, opaque(26), envelope, expectedDigest = sha(initial)) }
        assertState(store, 2L, next)
        assertEquals(1L, store.outboxCount())

        val duplicate = store.outbox(1L, 1, next, envelope, expectedDigest = sha(initial))
        assertTrue(duplicate.replayed)
        assertEquals(2L, duplicate.state.generation)
        assertArrayEquals(next, duplicate.state.sealed)
        assertArrayEquals(envelope, duplicate.outbox!!.envelope)
        assertState(store, 2L, next)
        assertEquals(1L, store.outboxCount())

        val wrongScope = PairStateStore(store.file, scope.copy(room = fixtureId(99)))
        expectRejected {
            wrongScope.outbox(2L, 3, opaque(27), opaque(28), expectedDigest = sha(next))
        }
        assertState(store, 2L, next)
        assertEquals(1L, store.outboxCount())

        val raw = SQLiteDatabase.openDatabase(store.file.path, null, SQLiteDatabase.OPEN_READWRITE)
        try {
            fun rejectedSql(sql: String) {
                try { raw.execSQL(sql) } catch (_: SQLiteException) { return }
                fail("expected SQLite trigger rejection")
            }
            rejectedSql("UPDATE pair_state SET generation = 4 WHERE id = 1")
            rejectedSql("UPDATE pair_state SET room = '${fixtureId(99)}', generation = 3 WHERE id = 1")
        } finally { raw.close() }
        assertState(store, 2L, next)
    }

    @Test
    fun concurrentIndependentHandlesRaceSameGenerationWithOneWinner() {
        val seed = store()
        val initial = opaque(30)
        seed.initialize(initial)
        val expected = sha(initial)
        val handles = listOf(PairStateStore(seed.file, scope), PairStateStore(seed.file, scope))
        val attempts = listOf(Attempt(fixtureId(1), opaque(31), opaque(32)), Attempt(fixtureId(2), opaque(33), opaque(34)))
        val ready = CountDownLatch(2)
        val go = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val futures = attempts.mapIndexed { index, attempt ->
                pool.submit(Callable<Result<CommitResult>> {
                    ready.countDown()
                    check(go.await(5, TimeUnit.SECONDS))
                    runCatching { handles[index].commitOutbox(1L, expectedSealedDigest = expected, clientMessageId = attempt.id, newSealed = attempt.state, envelope = attempt.envelope) }
                })
            }
            assertTrue(ready.await(5, TimeUnit.SECONDS))
            go.countDown()
            val results = futures.map { it.get(15, TimeUnit.SECONDS) }
            val winner = results.mapNotNull { it.getOrNull() }.single()
            assertEquals(1, results.count { it.exceptionOrNull() is PairStateRejected })
            val winningAttempt = attempts.single { it.id == winner.outbox!!.clientMessageId }
            val losingAttempt = attempts.single { it.id != winningAttempt.id }
            val reopened = store()
            assertState(reopened, 2L, winningAttempt.state)
            assertArrayEquals(winningAttempt.envelope, reopened.readOutbox(winningAttempt.id)!!.envelope)
            assertNull(reopened.readOutbox(losingAttempt.id))
            assertEquals(1L, reopened.outboxCount())
        } finally {
            pool.shutdownNow()
            pool.awaitTermination(5, TimeUnit.SECONDS)
        }
    }

    @Test
    fun inboxCommitIsAtomicAndReadsOnlyExactSealedBytes() {
        val db = store()
        val initial = opaque(40)
        val next = opaque(41)
        val sealed = opaque(42)
        db.initialize(initial)
        expectForced { db.inbox(1, 1, next, sealed, expectedDigest = sha(initial), afterState = { throw ForcedFailure() }) }
        expectForced { db.inbox(1, 1, next, sealed, expectedDigest = sha(initial), afterCoupled = { throw ForcedFailure() }) }
        assertState(db, 1, initial)
        assertEquals(0L, db.inboxCount())
        assertNull(db.readInbox(fixtureId(1)))
        db.inbox(1, 1, next, sealed, expectedDigest = sha(initial))
        val reopened = store()
        assertState(reopened, 2, next)
        assertArrayEquals(sealed, reopened.readInbox(fixtureId(1))!!.sealed)
        val duplicate = reopened.inbox(1, 1, next, sealed, expectedDigest = sha(initial))
        assertTrue(duplicate.replayed)
        assertArrayEquals(sealed, duplicate.inbox!!.sealed)
        expectRejected { reopened.inbox(1, 1, next, opaque(43), expectedDigest = sha(initial)) }
        expectRejected { reopened.inbox(1, 2, opaque(44), opaque(45), expectedDigest = sha(initial)) }
        assertState(reopened, 2, next)
        assertEquals(1L, reopened.inboxCount())
    }

    @Test
    fun boundsAndGenerationOverflowRejectBeforeMutation() {
        val db = store()
        val initial = opaque(50)
        db.initialize(initial)
        val expected = sha(initial)
        expectRejected { db.outbox(1, 1, ByteArray(MAX_SEALED_STATE_BYTES + 1), opaque(51), expectedDigest = expected) }
        expectRejected { db.outbox(1, 1, opaque(52), ByteArray(MAX_OUTBOX_ENVELOPE_BYTES + 1), expectedDigest = expected) }
        expectRejected { db.inbox(1, 1, opaque(53), ByteArray(MAX_INBOX_SEALED_BYTES + 1), expectedDigest = expected) }
        expectRejected { db.inbox(1, 1, opaque(54), ByteArray(0), expectedDigest = expected) }
        assertState(db, 1, initial)
        assertEquals(0L, db.outboxCount())
        assertEquals(0L, db.inboxCount())
        var state = opaque(55, MAX_SEALED_STATE_BYTES)
        db.outbox(1, 1, state, opaque(56, MAX_OUTBOX_ENVELOPE_BYTES), expectedDigest = expected)
        for (n in 2..MAX_OUTBOX_ROWS_PER_PAIR) {
            val next = opaque(60+n)
            db.outbox(n.toLong(), n, next, opaque(90+n), expectedDigest = sha(state))
            state = next
        }
        val capped = db.readState()
        expectRejected { db.outbox(capped.generation, MAX_OUTBOX_ROWS_PER_PAIR + 1, opaque(140), opaque(141), expectedDigest = capped.sealedDigest) }
        assertState(db, capped.generation, state)
        assertEquals(MAX_OUTBOX_ROWS_PER_PAIR.toLong(), db.outboxCount())

        val inboxStore = store("inbox-cap.sqlite")
        var inboxState = initial
        inboxStore.initialize(inboxState)
        for (n in 1..MAX_INBOX_ROWS_PER_PAIR) {
            val next = opaque(150 + n)
            inboxStore.inbox(n.toLong(), n, next, opaque(170 + n), expectedDigest = sha(inboxState))
            inboxState = next
        }
        val atInboxCap = inboxStore.readState()
        expectRejected { inboxStore.inbox(atInboxCap.generation, MAX_INBOX_ROWS_PER_PAIR + 1, opaque(190), opaque(191), expectedDigest = atInboxCap.sealedDigest) }
        assertState(inboxStore, atInboxCap.generation, inboxState)
        assertEquals(MAX_INBOX_ROWS_PER_PAIR.toLong(), inboxStore.inboxCount())
        val overflowStore = store("overflow.sqlite")
        overflowStore.initialize(state, initialGeneration = MAX_SQLITE_GENERATION)
        val atMax = overflowStore.readState()
        expectRejected { overflowStore.inbox(MAX_SQLITE_GENERATION, 1, opaque(142), opaque(143), expectedDigest = atMax.sealedDigest) }
        assertState(overflowStore, MAX_SQLITE_GENERATION, state)
        assertEquals(0L, overflowStore.inboxCount())
        val invalidInit = PairStateStore(File(root, "invalid-init.sqlite"), scope)
        expectRejected { invalidInit.initialize(initial, initialGeneration = 0L) }
        expectRejected { invalidInit.initialize(initial, initialGeneration = -1L) }
        assertFalse(File(root, "invalid-init.sqlite").exists())
    }

    @Test
    fun deferredConstraintCommitFailureDoesNotReturnCandidate() {
        val file = File(root, "deferred-commit.sqlite")
        assertTrue(root.mkdirs() || root.isDirectory)
        val db = SQLiteDatabase.openOrCreateDatabase(file, null)
        try {
            db.setForeignKeyConstraintsEnabled(true)
            db.execSQL("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
            db.execSQL("CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)")
            var candidateReleased = false
            try {
                committedTransaction(db) {
                    db.execSQL("INSERT INTO child VALUES (1, 999)")
                    true
                }
                candidateReleased = true
            } catch (_: SQLiteException) { }
            assertFalse(candidateReleased)
        } finally { db.close() }
        val reopened = SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READWRITE)
        try {
            reopened.rawQuery("SELECT COUNT(*) FROM child", null).use { cursor ->
                assertTrue(cursor.moveToFirst())
                assertEquals(0L, cursor.getLong(0))
            }
        } finally { reopened.close() }
    }

}
