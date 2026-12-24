package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import androidx.test.core.app.ApplicationProvider
import java.io.File
import kotlinx.coroutines.CancellationException
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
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
private const val MAX_SQLITE_GENERATION = 9223372036854775807L
private const val ZERO_DIGEST =
    "0000000000000000000000000000000000000000000000000000000000000000"
private const val NIL_UUID = "00000000-0000-0000-0000-000000000000"
private const val UUID_GLOB =
    "[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-" +
        "[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-" +
        "[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-" +
        "[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-" +
        "[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]"

private const val CREATE_PAIR_STATE_SQL =
    "CREATE TABLE pair_state (" +
        "id INTEGER PRIMARY KEY NOT NULL CHECK(typeof(id) = 'integer' AND id = 1), " +
        "scope_digest TEXT NOT NULL CHECK(typeof(scope_digest) = 'text' AND " +
        "length(scope_digest) = 64 AND length(CAST(scope_digest AS BLOB)) = 64 AND scope_digest NOT GLOB '*[^0-9a-f]*' AND scope_digest <> '${ZERO_DIGEST}'), " +
        "generation INTEGER NOT NULL CHECK(typeof(generation) = 'integer' AND generation > 0), " +
        "sealed_digest TEXT NOT NULL CHECK(typeof(sealed_digest) = 'text' AND " +
        "length(sealed_digest) = 64 AND length(CAST(sealed_digest AS BLOB)) = 64 AND sealed_digest NOT GLOB '*[^0-9a-f]*'), " +
        "sealed BLOB NOT NULL CHECK(typeof(sealed) = 'blob' AND " +
        "length(sealed) BETWEEN 1 AND $MAX_SEALED_STATE_BYTES))"

private const val CREATE_OUTBOX_SQL =
    "CREATE TABLE outbox (" +
        "pair_id INTEGER NOT NULL CHECK(typeof(pair_id) = 'integer' AND pair_id = 1) " +
        "REFERENCES pair_state(id), " +
        "client_message_id TEXT NOT NULL CHECK(typeof(client_message_id) = 'text' AND " +
        "length(client_message_id) = 36 AND length(CAST(client_message_id AS BLOB)) = 36 AND client_message_id <> '$NIL_UUID' AND " +
        "client_message_id GLOB '$UUID_GLOB'), " +
        "generation INTEGER NOT NULL CHECK(typeof(generation) = 'integer' AND generation > 0), " +
        "state_digest TEXT NOT NULL CHECK(typeof(state_digest) = 'text' AND " +
        "length(state_digest) = 64 AND length(CAST(state_digest AS BLOB)) = 64 AND state_digest NOT GLOB '*[^0-9a-f]*'), " +
        "envelope_digest TEXT NOT NULL CHECK(typeof(envelope_digest) = 'text' AND " +
        "length(envelope_digest) = 64 AND length(CAST(envelope_digest AS BLOB)) = 64 AND envelope_digest NOT GLOB '*[^0-9a-f]*'), " +
        "envelope BLOB NOT NULL CHECK(typeof(envelope) = 'blob' AND " +
        "length(envelope) BETWEEN 1 AND $MAX_OUTBOX_ENVELOPE_BYTES), " +
        "PRIMARY KEY(pair_id, client_message_id))"

private const val CREATE_INBOX_SQL =
    "CREATE TABLE inbox (" +
        "pair_id INTEGER NOT NULL CHECK(typeof(pair_id) = 'integer' AND pair_id = 1) " +
        "REFERENCES pair_state(id), " +
        "record_id TEXT NOT NULL CHECK(typeof(record_id) = 'text' AND " +
        "length(record_id) = 36 AND length(CAST(record_id AS BLOB)) = 36 AND record_id <> '$NIL_UUID' AND " +
        "record_id GLOB '$UUID_GLOB'), " +
        "generation INTEGER NOT NULL CHECK(typeof(generation) = 'integer' AND generation > 0), " +
        "state_digest TEXT NOT NULL CHECK(typeof(state_digest) = 'text' AND " +
        "length(state_digest) = 64 AND length(CAST(state_digest AS BLOB)) = 64 AND state_digest NOT GLOB '*[^0-9a-f]*'), " +
        "record_digest TEXT NOT NULL CHECK(typeof(record_digest) = 'text' AND " +
        "length(record_digest) = 64 AND length(CAST(record_digest AS BLOB)) = 64 AND record_digest NOT GLOB '*[^0-9a-f]*'), " +
        "sealed BLOB NOT NULL CHECK(typeof(sealed) = 'blob' AND " +
        "length(sealed) BETWEEN 1 AND $MAX_INBOX_SEALED_BYTES), " +
        "PRIMARY KEY(pair_id, record_id))"

private const val CREATE_PAIR_STATE_SCOPE_IMMUTABLE_SQL =
    "CREATE TRIGGER pair_state_scope_immutable BEFORE UPDATE ON pair_state " +
        "WHEN NEW.id IS NOT OLD.id OR NEW.scope_digest IS NOT OLD.scope_digest " +
        "BEGIN SELECT RAISE(ABORT, 'immutable pair scope'); END"

private const val CREATE_PAIR_STATE_GENERATION_GUARD_SQL =
    "CREATE TRIGGER pair_state_generation_guard BEFORE UPDATE ON pair_state " +
        "WHEN NEW.generation IS NOT (OLD.generation + 1) OR " +
        "OLD.generation >= $MAX_SQLITE_GENERATION " +
        "BEGIN SELECT RAISE(ABORT, 'non-monotonic generation'); END"

private const val CREATE_PAIR_STATE_NO_DELETE_SQL =
    "CREATE TRIGGER pair_state_no_delete BEFORE DELETE ON pair_state " +
        "BEGIN SELECT RAISE(ABORT, 'immutable pair row'); END"

private const val CREATE_OUTBOX_COUNT_GUARD_SQL =
    "CREATE TRIGGER outbox_count_guard BEFORE INSERT ON outbox " +
        "WHEN (SELECT COUNT(*) FROM outbox WHERE pair_id = NEW.pair_id) >= $MAX_OUTBOX_ROWS_PER_PAIR " +
        "BEGIN SELECT RAISE(ABORT, 'outbox cap'); END"

private const val CREATE_OUTBOX_GENERATION_GUARD_SQL =
    "CREATE TRIGGER outbox_generation_guard BEFORE INSERT ON outbox " +
        "WHEN NOT EXISTS (SELECT 1 FROM pair_state WHERE id = NEW.pair_id " +
        "AND generation = NEW.generation AND sealed_digest = NEW.state_digest) " +
        "BEGIN SELECT RAISE(ABORT, 'pair state mismatch'); END"

private const val CREATE_OUTBOX_NO_UPDATE_SQL =
    "CREATE TRIGGER outbox_no_update BEFORE UPDATE ON outbox " +
        "BEGIN SELECT RAISE(ABORT, 'immutable outbox row'); END"

private const val CREATE_OUTBOX_NO_DELETE_SQL =
    "CREATE TRIGGER outbox_no_delete BEFORE DELETE ON outbox " +
        "BEGIN SELECT RAISE(ABORT, 'immutable outbox row'); END"

private const val CREATE_INBOX_COUNT_GUARD_SQL =
    "CREATE TRIGGER inbox_count_guard BEFORE INSERT ON inbox " +
        "WHEN (SELECT COUNT(*) FROM inbox WHERE pair_id = NEW.pair_id) >= $MAX_INBOX_ROWS_PER_PAIR " +
        "BEGIN SELECT RAISE(ABORT, 'inbox cap'); END"

private const val CREATE_INBOX_GENERATION_GUARD_SQL =
    "CREATE TRIGGER inbox_generation_guard BEFORE INSERT ON inbox " +
        "WHEN NOT EXISTS (SELECT 1 FROM pair_state WHERE id = NEW.pair_id " +
        "AND generation = NEW.generation AND sealed_digest = NEW.state_digest) " +
        "BEGIN SELECT RAISE(ABORT, 'pair state mismatch'); END"

private const val CREATE_INBOX_NO_UPDATE_SQL =
    "CREATE TRIGGER inbox_no_update BEFORE UPDATE ON inbox " +
        "BEGIN SELECT RAISE(ABORT, 'immutable inbox row'); END"

private const val CREATE_INBOX_NO_DELETE_SQL =
    "CREATE TRIGGER inbox_no_delete BEFORE DELETE ON inbox " +
        "BEGIN SELECT RAISE(ABORT, 'immutable inbox row'); END"

private const val CHANGED_PAIR_STATE_NO_DELETE_SQL =
    "CREATE TRIGGER pair_state_no_delete BEFORE DELETE ON pair_state " +
        "BEGIN SELECT RAISE(ABORT, 'changed'); END"

private data class ExpectedSchemaObject(
    val type: String,
    val name: String,
    val tableName: String,
    val sql: String,
)

private val EXPECTED_SCHEMA_OBJECTS = listOf(
    ExpectedSchemaObject("table", "pair_state", "pair_state", CREATE_PAIR_STATE_SQL),
    ExpectedSchemaObject("table", "outbox", "outbox", CREATE_OUTBOX_SQL),
    ExpectedSchemaObject("table", "inbox", "inbox", CREATE_INBOX_SQL),
    ExpectedSchemaObject(
        "trigger",
        "pair_state_scope_immutable",
        "pair_state",
        CREATE_PAIR_STATE_SCOPE_IMMUTABLE_SQL,
    ),
    ExpectedSchemaObject(
        "trigger",
        "pair_state_generation_guard",
        "pair_state",
        CREATE_PAIR_STATE_GENERATION_GUARD_SQL,
    ),
    ExpectedSchemaObject(
        "trigger",
        "pair_state_no_delete",
        "pair_state",
        CREATE_PAIR_STATE_NO_DELETE_SQL,
    ),
    ExpectedSchemaObject("trigger", "outbox_count_guard", "outbox", CREATE_OUTBOX_COUNT_GUARD_SQL),
    ExpectedSchemaObject(
        "trigger",
        "outbox_generation_guard",
        "outbox",
        CREATE_OUTBOX_GENERATION_GUARD_SQL,
    ),
    ExpectedSchemaObject("trigger", "outbox_no_update", "outbox", CREATE_OUTBOX_NO_UPDATE_SQL),
    ExpectedSchemaObject("trigger", "outbox_no_delete", "outbox", CREATE_OUTBOX_NO_DELETE_SQL),
    ExpectedSchemaObject("trigger", "inbox_count_guard", "inbox", CREATE_INBOX_COUNT_GUARD_SQL),
    ExpectedSchemaObject(
        "trigger",
        "inbox_generation_guard",
        "inbox",
        CREATE_INBOX_GENERATION_GUARD_SQL,
    ),
    ExpectedSchemaObject("trigger", "inbox_no_update", "inbox", CREATE_INBOX_NO_UPDATE_SQL),
    ExpectedSchemaObject("trigger", "inbox_no_delete", "inbox", CREATE_INBOX_NO_DELETE_SQL),
)

private val EXPECTED_IMPLICIT_INDEXES = mapOf(
    "sqlite_autoindex_outbox_1" to "outbox",
    "sqlite_autoindex_inbox_1" to "inbox",
)

private data class ExtraMainObject(
    val type: String,
    val name: String,
    val createSql: String,
    val dropSql: String,
)

private val EXTRA_MAIN_OBJECTS = listOf(
    ExtraMainObject(
        "table",
        "extra_table",
        "CREATE TABLE extra_table (value TEXT)",
        "DROP TABLE extra_table",
    ),
    ExtraMainObject(
        "view",
        "extra_view",
        "CREATE VIEW extra_view AS SELECT 1",
        "DROP VIEW extra_view",
    ),
    ExtraMainObject(
        "index",
        "extra_outbox_index",
        "CREATE INDEX extra_outbox_index ON outbox(client_message_id)",
        "DROP INDEX extra_outbox_index",
    ),
    ExtraMainObject(
        "trigger",
        "extra_trigger",
        "CREATE TRIGGER extra_trigger BEFORE INSERT ON pair_state " +
            "BEGIN SELECT RAISE(ABORT, 'extra'); END",
        "DROP TRIGGER extra_trigger",
    ),
)

private data class ActualSchemaObject(
    val tableName: String,
    val sql: String?,
)

private data class StoredStateRow(
    val scopeDigest: String,
    val generation: Long,
    val sealedDigest: String,
    val sealed: ByteArray,
)

private data class StoredOutboxRow(
    val clientMessageId: String,
    val generation: Long,
    val stateDigest: String,
    val envelopeDigest: String,
    val envelope: ByteArray,
)

private data class StoredInboxRow(
    val recordId: String,
    val generation: Long,
    val stateDigest: String,
    val recordDigest: String,
    val sealed: ByteArray,
)

private fun rejectAssertion(message: String): Nothing = throw AssertionError(message)

private fun fixtureId(n: Int): String = n.toString(16).padStart(8, '0') +
    "-0000-4000-8000-" + n.toString(16).padStart(12, '0')

private fun digest(tag: Int): String =
    tag.toString(16).padStart(8, '0').repeat(8)

private fun opaque(tag: Int, size: Int = 64): ByteArray =
    ByteArray(size) { index -> ((tag * 37 + index * 11 + (index ushr 8)) and 0xff).toByte() }

private fun openConfiguredJournal(file: File): SQLiteDatabase {
    val parent = file.parentFile
    if (parent != null && !parent.isDirectory && !parent.mkdirs()) {
        rejectAssertion("could not create test database directory")
    }
    val database = SQLiteDatabase.openOrCreateDatabase(file, null)
    try {
        configureValidFlags(database)
    } catch (e: Throwable) {
        database.close()
        throw e
    }
    return database
}

private fun configureValidFlags(database: SQLiteDatabase) {
    database.execSQL("PRAGMA foreign_keys = ON")
    database.execSQL("PRAGMA recursive_triggers = ON")
    database.execSQL("PRAGMA ignore_check_constraints = OFF")
    database.execSQL("PRAGMA writable_schema = OFF")
    check(pragmaInt(database, "PRAGMA foreign_keys") == 1)
    check(pragmaInt(database, "PRAGMA recursive_triggers") == 1)
    check(pragmaInt(database, "PRAGMA ignore_check_constraints") == 0)
    check(pragmaInt(database, "PRAGMA writable_schema") == 0)
}

private fun pragmaInt(database: SQLiteDatabase, sql: String): Int =
    database.rawQuery(sql, null).use { cursor ->
        if (!cursor.moveToFirst() || cursor.getType(0) != Cursor.FIELD_TYPE_INTEGER) {
            rejectAssertion("missing integer pragma result for $sql")
        }
        val value = cursor.getInt(0)
        if (cursor.moveToNext()) rejectAssertion("multiple pragma rows for $sql")
        value
    }

private fun <T> inTransaction(database: SQLiteDatabase, block: () -> T): T {
    check(!database.inTransaction())
    database.beginTransaction()
    try {
        val result = block()
        database.setTransactionSuccessful()
        return result
    } finally {
        database.endTransaction()
    }
}

private fun <T> withInitializedJournal(file: File, block: (SQLiteDatabase) -> T): T {
    val database = openConfiguredJournal(file)
    try {
        return inTransaction(database) {
            PairStateJournalSchema.create(database)
            PairStateJournalSchema.validate(database)
            block(database)
        }
    } finally {
        database.close()
    }
}

private fun createValidJournal(file: File) {
    withInitializedJournal(file) { }
}

private fun expectSchemaRejected(block: () -> Unit) {
    try {
        block()
    } catch (e: PairStateJournalSchemaException) {
        assertEquals("pair state journal schema unavailable", e.message)
        assertNull(e.cause)
        return
    }
    fail("expected PairStateJournalSchemaException")
}

private fun expectInTransactionRejected(database: SQLiteDatabase, block: () -> Unit) {
    check(!database.inTransaction())
    database.beginTransaction()
    try {
        expectSchemaRejected(block)
    } finally {
        database.endTransaction()
    }
}

private fun expectSqlRejected(block: () -> Unit) {
    try {
        block()
    } catch (e: SQLiteException) {
        val message = e.message.orEmpty()
        if (message.contains("syntax error", ignoreCase = true) ||
            message.contains("no such ", ignoreCase = true)
        ) {
            throw AssertionError("unexpected SQL failure: $message", e)
        }
        return
    }
    fail("expected SQLiteException")
}

private fun assertNoSchema(database: SQLiteDatabase, expectedVersion: Int) {
    assertEquals(expectedVersion, pragmaInt(database, "PRAGMA main.user_version"))
    database.rawQuery(
        "SELECT name FROM main.sqlite_master WHERE name <> 'android_metadata'",
        null,
    ).use { cursor ->
        if (cursor.moveToFirst()) {
            rejectAssertion("unexpected schema object after rejected initialization: ${cursor.getString(0)}")
        }
    }
}

private fun assertExactSchema(database: SQLiteDatabase) {
    val actual = LinkedHashMap<String, ActualSchemaObject>()
    database.rawQuery(
        "SELECT type, name, tbl_name, sql FROM main.sqlite_master",
        null,
    ).use { cursor ->
        while (cursor.moveToNext()) {
            val type = cursor.getString(0) ?: rejectAssertion("null schema type")
            val name = cursor.getString(1) ?: rejectAssertion("null schema name")
            val tableName = cursor.getString(2) ?: rejectAssertion("null schema table name")
            val sql = when (cursor.getType(3)) {
                Cursor.FIELD_TYPE_NULL -> null
                Cursor.FIELD_TYPE_STRING -> cursor.getString(3)
                else -> rejectAssertion("unexpected sqlite_master.sql type")
            }
            val key = "$type:$name"
            if (actual.put(key, ActualSchemaObject(tableName, sql)) != null) {
                rejectAssertion("duplicate schema object $key")
            }
        }
    }
    for (expected in EXPECTED_SCHEMA_OBJECTS) {
        val key = "${expected.type}:${expected.name}"
        val entry = actual.remove(key) ?: rejectAssertion("missing schema object $key")
        assertEquals("table for $key", expected.tableName, entry.tableName)
        assertEquals("sql for $key", expected.sql, entry.sql?.trim())
    }
    for ((name, tableName) in EXPECTED_IMPLICIT_INDEXES) {
        val key = "index:$name"
        val entry = actual.remove(key) ?: rejectAssertion("missing schema object $key")
        assertEquals("table for $key", tableName, entry.tableName)
        assertNull("sql for $key", entry.sql)
    }
    val androidMetadata = actual.remove("table:android_metadata")
    if (androidMetadata != null) {
        assertEquals("android_metadata", androidMetadata.tableName)
        assertNotNull("android_metadata sql", androidMetadata.sql)
        assertNotNull(androidMetadata.sql?.trim())
    }
    if (actual.isNotEmpty()) {
        rejectAssertion("unexpected schema objects: ${actual.keys}")
    }
}

private fun SQLiteDatabase.mainSchemaSnapshot(): List<String> = schemaSnapshot("main")

private fun SQLiteDatabase.tempSchemaSnapshot(): List<String> = schemaSnapshot("temp")

private fun SQLiteDatabase.schemaSnapshot(schema: String): List<String> {
    val rows = ArrayList<String>()
    rawQuery(
        "SELECT type, name, tbl_name, sql FROM $schema.sqlite_master ORDER BY type, name",
        null,
    ).use { cursor ->
        while (cursor.moveToNext()) {
            val sql = if (cursor.isNull(3)) "<null>" else cursor.getString(3)
            rows += "${cursor.getString(0)}|${cursor.getString(1)}|${cursor.getString(2)}|$sql"
        }
    }
    return rows
}

private fun mainObjectSql(database: SQLiteDatabase, type: String, name: String): String? =
    database.rawQuery(
        "SELECT sql FROM main.sqlite_master WHERE type = ? AND name = ?",
        arrayOf(type, name),
    ).use { cursor ->
        if (!cursor.moveToFirst() || cursor.isNull(0)) null else cursor.getString(0)
    }

private fun databaseNames(database: SQLiteDatabase): Set<String> {
    val names = LinkedHashSet<String>()
    database.rawQuery("PRAGMA database_list", null).use { cursor ->
        while (cursor.moveToNext()) {
            val name = cursor.getString(1) ?: rejectAssertion("null database name")
            names += name
        }
    }
    return names
}

private fun SQLiteDatabase.dataSnapshot(): List<String> {
    val rows = ArrayList<String>()
    rawQuery(
        "SELECT id, scope_digest, generation, sealed_digest, hex(sealed) " +
            "FROM pair_state ORDER BY id",
        null,
    ).use { cursor ->
        while (cursor.moveToNext()) {
            rows += "state|${cursor.getLong(0)}|${cursor.getString(1)}|" +
                "${cursor.getLong(2)}|${cursor.getString(3)}|${cursor.getString(4)}"
        }
    }
    rawQuery(
        "SELECT pair_id, client_message_id, generation, state_digest, envelope_digest, hex(envelope) " +
            "FROM outbox ORDER BY client_message_id",
        null,
    ).use { cursor ->
        while (cursor.moveToNext()) {
            rows += "outbox|${cursor.getLong(0)}|${cursor.getString(1)}|" +
                "${cursor.getLong(2)}|${cursor.getString(3)}|${cursor.getString(4)}|${cursor.getString(5)}"
        }
    }
    rawQuery(
        "SELECT pair_id, record_id, generation, state_digest, record_digest, hex(sealed) " +
            "FROM inbox ORDER BY record_id",
        null,
    ).use { cursor ->
        while (cursor.moveToNext()) {
            rows += "inbox|${cursor.getLong(0)}|${cursor.getString(1)}|" +
                "${cursor.getLong(2)}|${cursor.getString(3)}|${cursor.getString(4)}|${cursor.getString(5)}"
        }
    }
    return rows
}

private fun SQLiteDatabase.readStateRow(): StoredStateRow? =
    rawQuery(
        "SELECT scope_digest, generation, sealed_digest, sealed FROM pair_state WHERE id = 1",
        null,
    ).use { cursor ->
        if (!cursor.moveToFirst()) return null
        if (cursor.getType(0) != Cursor.FIELD_TYPE_STRING ||
            cursor.getType(1) != Cursor.FIELD_TYPE_INTEGER ||
            cursor.getType(2) != Cursor.FIELD_TYPE_STRING ||
            cursor.getType(3) != Cursor.FIELD_TYPE_BLOB
        ) {
            rejectAssertion("unexpected pair_state column types")
        }
        val row = StoredStateRow(
            scopeDigest = cursor.getString(0) ?: rejectAssertion("null scope_digest"),
            generation = cursor.getLong(1),
            sealedDigest = cursor.getString(2) ?: rejectAssertion("null sealed_digest"),
            sealed = cursor.getBlob(3) ?: rejectAssertion("null sealed"),
        )
        if (cursor.moveToNext()) rejectAssertion("multiple pair_state rows")
        row
    }

private fun SQLiteDatabase.readOutboxRow(clientMessageId: String): StoredOutboxRow? =
    rawQuery(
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
            rejectAssertion("unexpected outbox column types")
        }
        val row = StoredOutboxRow(
            clientMessageId = cursor.getString(0) ?: rejectAssertion("null client_message_id"),
            generation = cursor.getLong(1),
            stateDigest = cursor.getString(2) ?: rejectAssertion("null outbox state_digest"),
            envelopeDigest = cursor.getString(3) ?: rejectAssertion("null envelope_digest"),
            envelope = cursor.getBlob(4) ?: rejectAssertion("null envelope"),
        )
        if (cursor.moveToNext()) rejectAssertion("multiple outbox rows for one id")
        row
    }

private fun SQLiteDatabase.readInboxRow(recordId: String): StoredInboxRow? =
    rawQuery(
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
            rejectAssertion("unexpected inbox column types")
        }
        val row = StoredInboxRow(
            recordId = cursor.getString(0) ?: rejectAssertion("null record_id"),
            generation = cursor.getLong(1),
            stateDigest = cursor.getString(2) ?: rejectAssertion("null inbox state_digest"),
            recordDigest = cursor.getString(3) ?: rejectAssertion("null record_digest"),
            sealed = cursor.getBlob(4) ?: rejectAssertion("null inbox sealed"),
        )
        if (cursor.moveToNext()) rejectAssertion("multiple inbox rows for one id")
        row
    }

private fun assertStoredState(
    database: SQLiteDatabase,
    scopeDigest: String,
    generation: Long,
    sealedDigest: String,
    sealed: ByteArray,
) {
    val row = database.readStateRow() ?: rejectAssertion("missing pair_state row")
    assertEquals(scopeDigest, row.scopeDigest)
    assertEquals(generation, row.generation)
    assertEquals(sealedDigest, row.sealedDigest)
    assertArrayEquals(sealed, row.sealed)
}

private fun assertStoredOutbox(
    database: SQLiteDatabase,
    clientMessageId: String,
    generation: Long,
    stateDigest: String,
    envelopeDigest: String,
    envelope: ByteArray,
) {
    val row = database.readOutboxRow(clientMessageId) ?: rejectAssertion("missing outbox row")
    assertEquals(clientMessageId, row.clientMessageId)
    assertEquals(generation, row.generation)
    assertEquals(stateDigest, row.stateDigest)
    assertEquals(envelopeDigest, row.envelopeDigest)
    assertArrayEquals(envelope, row.envelope)
}

private fun assertStoredInbox(
    database: SQLiteDatabase,
    recordId: String,
    generation: Long,
    stateDigest: String,
    recordDigest: String,
    sealed: ByteArray,
) {
    val row = database.readInboxRow(recordId) ?: rejectAssertion("missing inbox row")
    assertEquals(recordId, row.recordId)
    assertEquals(generation, row.generation)
    assertEquals(stateDigest, row.stateDigest)
    assertEquals(recordDigest, row.recordDigest)
    assertArrayEquals(sealed, row.sealed)
}

private fun SQLiteDatabase.rowCount(table: String): Long =
    rawQuery("SELECT COUNT(*) FROM $table", null).use { cursor ->
        if (!cursor.moveToFirst() || cursor.getType(0) != Cursor.FIELD_TYPE_INTEGER) {
            rejectAssertion("missing table count for $table")
        }
        cursor.getLong(0)
    }

private fun SQLiteDatabase.insertStateRow(
    scopeDigest: String = digest(1),
    generation: Long = 1L,
    sealedDigest: String = digest(2),
    sealed: ByteArray = opaque(1),
    generationText: String? = null,
) {
    compileStatement(
        "INSERT INTO pair_state (id, scope_digest, generation, sealed_digest, sealed) " +
            "VALUES (1, ?, ?, ?, ?)",
    ).use { statement ->
        statement.bindString(1, scopeDigest)
        if (generationText != null) {
            statement.bindString(2, generationText)
        } else {
            statement.bindLong(2, generation)
        }
        statement.bindString(3, sealedDigest)
        statement.bindBlob(4, sealed)
        if (statement.executeInsert() == -1L) rejectAssertion("pair_state insert returned -1")
    }
}

private fun SQLiteDatabase.insertOutboxRow(
    clientMessageId: String = fixtureId(1),
    generation: Long = 1L,
    stateDigest: String = digest(2),
    envelopeDigest: String = digest(3),
    envelope: ByteArray = opaque(2),
    generationText: String? = null,
) {
    compileStatement(
        "INSERT INTO outbox " +
            "(pair_id, client_message_id, generation, state_digest, envelope_digest, envelope) " +
            "VALUES (1, ?, ?, ?, ?, ?)",
    ).use { statement ->
        statement.bindString(1, clientMessageId)
        if (generationText != null) {
            statement.bindString(2, generationText)
        } else {
            statement.bindLong(2, generation)
        }
        statement.bindString(3, stateDigest)
        statement.bindString(4, envelopeDigest)
        statement.bindBlob(5, envelope)
        if (statement.executeInsert() == -1L) rejectAssertion("outbox insert returned -1")
    }
}

private fun SQLiteDatabase.insertInboxRow(
    recordId: String = fixtureId(1),
    generation: Long = 1L,
    stateDigest: String = digest(2),
    recordDigest: String = digest(3),
    sealed: ByteArray = opaque(3),
    generationText: String? = null,
) {
    compileStatement(
        "INSERT INTO inbox " +
            "(pair_id, record_id, generation, state_digest, record_digest, sealed) " +
            "VALUES (1, ?, ?, ?, ?, ?)",
    ).use { statement ->
        statement.bindString(1, recordId)
        if (generationText != null) {
            statement.bindString(2, generationText)
        } else {
            statement.bindLong(2, generation)
        }
        statement.bindString(3, stateDigest)
        statement.bindString(4, recordDigest)
        statement.bindBlob(5, sealed)
        if (statement.executeInsert() == -1L) rejectAssertion("inbox insert returned -1")
    }
}

private fun SQLiteDatabase.updateStateRow(
    generation: Long,
    scopeDigest: String = digest(1),
    sealedDigest: String = digest(2),
    sealed: ByteArray = opaque(1),
): Int =
    compileStatement(
        "UPDATE pair_state SET scope_digest = ?, generation = ?, sealed_digest = ?, sealed = ? " +
            "WHERE id = 1",
    ).use { statement ->
        statement.bindString(1, scopeDigest)
        statement.bindLong(2, generation)
        statement.bindString(3, sealedDigest)
        statement.bindBlob(4, sealed)
        statement.executeUpdateDelete()
    }

private fun assertRolledBackInitialization(file: File, failure: Exception) {
    val database = openConfiguredJournal(file)
    var thrown: Throwable? = null
    try {
        database.beginTransaction()
        try {
            PairStateJournalSchema.create(database)
            PairStateJournalSchema.validate(database)
            throw failure
        } catch (e: Throwable) {
            thrown = e
        } finally {
            database.endTransaction()
        }
        assertSame(failure, thrown)
        assertFalse(database.inTransaction())
        assertNoSchema(database, expectedVersion = 0)
    } finally {
        database.close()
    }
    val reopened = openConfiguredJournal(file)
    try {
        assertFalse(reopened.inTransaction())
        assertNoSchema(reopened, expectedVersion = 0)
    } finally {
        reopened.close()
    }
}

/**
 * Exercises the native SQLite schema object without opening production storage or
 * using real record data. Every fixture database is created below the test-owned
 * no-backup directory and removed in [tearDown].
 */
@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairStateJournalSchemaTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val root = File(
        context.noBackupFilesDir,
        "pair-state-journal-schema-test-${System.nanoTime()}",
    )

    @After
    fun tearDown() {
        root.deleteRecursively()
    }

    @Test
    fun createAndValidateExactSchemaInsideCallerTransaction() {
        val file = File(root, "exact-schema.sqlite")
        val database = openConfiguredJournal(file)
        try {
            assertFalse(database.inTransaction())
            database.beginTransaction()
            try {
                PairStateJournalSchema.create(database)
                assertTrue(database.inTransaction())
                PairStateJournalSchema.validate(database)
                assertTrue(database.inTransaction())
                assertEquals(PAIR_SCHEMA_VERSION, pragmaInt(database, "PRAGMA main.user_version"))
                assertEquals(1, pragmaInt(database, "PRAGMA foreign_keys"))
                assertEquals(1, pragmaInt(database, "PRAGMA recursive_triggers"))
                assertEquals(0, pragmaInt(database, "PRAGMA ignore_check_constraints"))
                assertEquals(0, pragmaInt(database, "PRAGMA writable_schema"))
                assertExactSchema(database)
                database.setTransactionSuccessful()
            } finally {
                database.endTransaction()
            }
            assertFalse(database.inTransaction())
            assertEquals(PAIR_SCHEMA_VERSION, pragmaInt(database, "PRAGMA main.user_version"))
            assertExactSchema(database)
        } finally {
            database.close()
        }

        val reopened = openConfiguredJournal(file)
        try {
            val before = reopened.mainSchemaSnapshot()
            inTransaction(reopened) {
                PairStateJournalSchema.validate(reopened)
                assertEquals(before, reopened.mainSchemaSnapshot())
            }
            assertEquals(PAIR_SCHEMA_VERSION, pragmaInt(reopened, "PRAGMA main.user_version"))
            assertExactSchema(reopened)
        } finally {
            reopened.close()
        }
    }

    @Test
    fun failedAndCanceledInitializationRollsBackSchemaAndVersion() {
        assertRolledBackInitialization(
            File(root, "failed-init.sqlite"),
            IllegalStateException("synthetic initialization failure"),
        )
        assertRolledBackInitialization(
            File(root, "canceled-init.sqlite"),
            CancellationException("synthetic initialization cancellation"),
        )
    }

    @Test
    fun rejectsMissingTransactionInvalidFlagsAndUnknownUserVersionWithoutRepair() {
        val noTransactionDatabase = openConfiguredJournal(File(root, "missing-txn-create.sqlite"))
        try {
            assertFalse(noTransactionDatabase.inTransaction())
            expectSchemaRejected { PairStateJournalSchema.create(noTransactionDatabase) }
            assertFalse(noTransactionDatabase.inTransaction())
            assertNoSchema(noTransactionDatabase, expectedVersion = 0)
        } finally {
            noTransactionDatabase.close()
        }

        val validTemplate = File(root, "missing-txn-validate.sqlite")
        createValidJournal(validTemplate)
        val noTransactionValidate = openConfiguredJournal(validTemplate)
        try {
            assertFalse(noTransactionValidate.inTransaction())
            val before = noTransactionValidate.mainSchemaSnapshot()
            expectSchemaRejected { PairStateJournalSchema.validate(noTransactionValidate) }
            assertFalse(noTransactionValidate.inTransaction())
            assertEquals(before, noTransactionValidate.mainSchemaSnapshot())
            assertEquals(
                PAIR_SCHEMA_VERSION,
                pragmaInt(noTransactionValidate, "PRAGMA main.user_version"),
            )
        } finally {
            noTransactionValidate.close()
        }

        val invalidFlags = listOf(
            "foreign-keys" to "PRAGMA foreign_keys = OFF",
            "recursive-triggers" to "PRAGMA recursive_triggers = OFF",
            "ignore-check-constraints" to "PRAGMA ignore_check_constraints = ON",
            "writable-schema" to "PRAGMA writable_schema = ON",
        )
        for ((label, override) in invalidFlags) {
            val createDatabase = openConfiguredJournal(File(root, "create-flag-$label.sqlite"))
            try {
                createDatabase.execSQL(override)
                expectInTransactionRejected(createDatabase) {
                    PairStateJournalSchema.create(createDatabase)
                }
                assertNoSchema(createDatabase, expectedVersion = 0)
            } finally {
                createDatabase.close()
            }

            val validateFile = File(root, "validate-flag-$label.sqlite")
            createValidJournal(validateFile)
            val validateDatabase = openConfiguredJournal(validateFile)
            try {
                validateDatabase.execSQL(override)
                val before = validateDatabase.mainSchemaSnapshot()
                expectInTransactionRejected(validateDatabase) {
                    PairStateJournalSchema.validate(validateDatabase)
                }
                assertEquals(before, validateDatabase.mainSchemaSnapshot())
                assertEquals(
                    PAIR_SCHEMA_VERSION,
                    pragmaInt(validateDatabase, "PRAGMA main.user_version"),
                )
            } finally {
                validateDatabase.close()
            }
        }

        for (version in listOf(1, 2, 7)) {
            val createDatabase = openConfiguredJournal(File(root, "create-version-$version.sqlite"))
            try {
                createDatabase.execSQL("PRAGMA main.user_version = $version")
                expectInTransactionRejected(createDatabase) {
                    PairStateJournalSchema.create(createDatabase)
                }
                assertNoSchema(createDatabase, expectedVersion = version)
            } finally {
                createDatabase.close()
            }
        }

        for (version in listOf(0, 2)) {
            val validateFile = File(root, "validate-version-$version.sqlite")
            createValidJournal(validateFile)
            val validateDatabase = openConfiguredJournal(validateFile)
            try {
                validateDatabase.execSQL("PRAGMA main.user_version = $version")
                val before = validateDatabase.mainSchemaSnapshot()
                expectInTransactionRejected(validateDatabase) {
                    PairStateJournalSchema.validate(validateDatabase)
                }
                assertEquals(before, validateDatabase.mainSchemaSnapshot())
                assertEquals(
                    version,
                    pragmaInt(validateDatabase, "PRAGMA main.user_version"),
                )
            } finally {
                validateDatabase.close()
            }
        }
    }

    @Test
    fun rejectsUnexpectedObjectsChangedTriggerTempShadowAndAttachedDatabaseWithoutRepair() {
        val file = File(root, "validation-integrity.sqlite")
        val database = openConfiguredJournal(file)
        try {
            database.beginTransaction()
            try {
                PairStateJournalSchema.create(database)
                PairStateJournalSchema.validate(database)
                val baseline = database.mainSchemaSnapshot()
                assertExactSchema(database)

                for (extra in EXTRA_MAIN_OBJECTS) {
                    database.execSQL(extra.createSql)
                    val withExtra = database.mainSchemaSnapshot()
                    assertTrue(
                        "${extra.type}:${extra.name} was not created",
                        withExtra.any { it.startsWith("${extra.type}|${extra.name}|") },
                    )
                    expectSchemaRejected { PairStateJournalSchema.validate(database) }
                    assertEquals(withExtra, database.mainSchemaSnapshot())
                    database.execSQL(extra.dropSql)
                    assertEquals(baseline, database.mainSchemaSnapshot())
                }

                database.execSQL("DROP TRIGGER pair_state_no_delete")
                database.execSQL(CHANGED_PAIR_STATE_NO_DELETE_SQL)
                val altered = database.mainSchemaSnapshot()
                expectSchemaRejected { PairStateJournalSchema.validate(database) }
                assertEquals(altered, database.mainSchemaSnapshot())
                assertEquals(
                    CHANGED_PAIR_STATE_NO_DELETE_SQL,
                    mainObjectSql(database, "trigger", "pair_state_no_delete"),
                )
                database.execSQL("DROP TRIGGER pair_state_no_delete")
                database.execSQL(CREATE_PAIR_STATE_NO_DELETE_SQL)
                assertEquals(baseline, database.mainSchemaSnapshot())

                database.execSQL("CREATE TEMP TABLE outbox (shadow TEXT)")
                val mainBeforeTemp = database.mainSchemaSnapshot()
                val tempBefore = database.tempSchemaSnapshot()
                assertTrue(
                    tempBefore.any { it.startsWith("table|outbox|outbox|") },
                )
                expectSchemaRejected { PairStateJournalSchema.validate(database) }
                assertEquals(mainBeforeTemp, database.mainSchemaSnapshot())
                assertEquals(tempBefore, database.tempSchemaSnapshot())
                database.execSQL("DROP TABLE temp.outbox")
                assertTrue(database.tempSchemaSnapshot().isEmpty())
                PairStateJournalSchema.validate(database)
                database.setTransactionSuccessful()
            } finally {
                database.endTransaction()
            }

            val attachedPath = File(root, "attached-validate.sqlite")
                .absolutePath.replace("'", "''")
            database.execSQL("ATTACH DATABASE '$attachedPath' AS attached_shadow")
            try {
                val before = database.mainSchemaSnapshot()
                expectInTransactionRejected(database) {
                    PairStateJournalSchema.validate(database)
                }
                assertEquals(before, database.mainSchemaSnapshot())
                assertTrue(databaseNames(database).contains("attached_shadow"))
                assertEquals(
                    PAIR_SCHEMA_VERSION,
                    pragmaInt(database, "PRAGMA main.user_version"),
                )
            } finally {
                database.execSQL("DETACH DATABASE attached_shadow")
            }
            assertFalse(databaseNames(database).contains("attached_shadow"))
        } finally {
            database.close()
        }

        val empty = openConfiguredJournal(File(root, "attached-create.sqlite"))
        try {
            val attachedPath = File(root, "attached-create-shadow.sqlite")
                .absolutePath.replace("'", "''")
            empty.execSQL("ATTACH DATABASE '$attachedPath' AS attached_shadow")
            try {
                expectInTransactionRejected(empty) {
                    PairStateJournalSchema.create(empty)
                }
                assertNoSchema(empty, expectedVersion = 0)
                assertTrue(databaseNames(empty).contains("attached_shadow"))
            } finally {
                empty.execSQL("DETACH DATABASE attached_shadow")
            }
        } finally {
            empty.close()
        }
    }

    @Test
    fun insertsSyntheticOpaqueRowsAndRejectsMalformedBoundText() {
        val file = File(root, "valid-text-rows.sqlite")
        val stateScope = digest(1)
        val stateSealed = opaque(10)
        val stateDigest = digest(2)
        val outboxId = fixtureId(1)
        val envelope = opaque(11, 128)
        val envelopeDigest = digest(3)
        val inboxId = fixtureId(2)
        val inboxSealed = opaque(12, 96)
        val recordDigest = digest(4)
        val nul = "\u0000suffix"

        withInitializedJournal(file) { database ->
            val empty = database.dataSnapshot()
            expectSqlRejected {
                database.insertStateRow(scopeDigest = stateScope + nul)
            }
            expectSqlRejected {
                database.insertStateRow(sealedDigest = stateDigest + nul)
            }
            assertEquals(empty, database.dataSnapshot())

            database.insertStateRow(
                scopeDigest = stateScope,
                generation = 1L,
                sealedDigest = stateDigest,
                sealed = stateSealed,
            )
            assertStoredState(database, stateScope, 1L, stateDigest, stateSealed)

            database.insertOutboxRow(
                clientMessageId = outboxId,
                generation = 1L,
                stateDigest = stateDigest,
                envelopeDigest = envelopeDigest,
                envelope = envelope,
            )
            assertStoredOutbox(
                database,
                outboxId,
                1L,
                stateDigest,
                envelopeDigest,
                envelope,
            )

            database.insertInboxRow(
                recordId = inboxId,
                generation = 1L,
                stateDigest = stateDigest,
                recordDigest = recordDigest,
                sealed = inboxSealed,
            )
            assertStoredInbox(database, inboxId, 1L, stateDigest, recordDigest, inboxSealed)
            val baseline = database.dataSnapshot()

            val invalidIds = listOf(
                NIL_UUID,
                fixtureId(0xabc).uppercase(),
                fixtureId(7).replace("-", ""),
                fixtureId(7).replaceFirst("-", "a"),
            )
            for (badId in invalidIds) {
                expectSqlRejected { database.insertOutboxRow(clientMessageId = badId) }
                expectSqlRejected { database.insertInboxRow(recordId = badId) }
                assertEquals(baseline, database.dataSnapshot())
            }

            expectSqlRejected {
                database.insertOutboxRow(clientMessageId = fixtureId(8) + nul)
            }
            expectSqlRejected {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(8),
                    stateDigest = stateDigest + nul,
                )
            }
            expectSqlRejected {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(8),
                    envelopeDigest = envelopeDigest + nul,
                )
            }
            expectSqlRejected {
                database.insertInboxRow(recordId = fixtureId(9) + nul)
            }
            expectSqlRejected {
                database.insertInboxRow(
                    recordId = fixtureId(9),
                    stateDigest = stateDigest + nul,
                )
            }
            expectSqlRejected {
                database.insertInboxRow(
                    recordId = fixtureId(9),
                    recordDigest = recordDigest + nul,
                )
            }
            assertEquals(baseline, database.dataSnapshot())
        }

        val reopened = openConfiguredJournal(file)
        try {
            assertStoredState(reopened, stateScope, 1L, stateDigest, stateSealed)
            assertStoredOutbox(reopened, outboxId, 1L, stateDigest, envelopeDigest, envelope)
            assertStoredInbox(reopened, inboxId, 1L, stateDigest, recordDigest, inboxSealed)
        } finally {
            reopened.close()
        }
    }

    @Test
    fun rejectsInvalidScopeDigestsNonIntegerGenerationsOversizedBlobsAndCoupledMismatches() {
        withInitializedJournal(File(root, "value-constraints.sqlite")) { database ->
            val empty = database.dataSnapshot()
            expectSqlRejected {
                database.insertStateRow(scopeDigest = ZERO_DIGEST)
            }
            expectSqlRejected {
                database.insertStateRow(scopeDigest = "g".repeat(64))
            }
            expectSqlRejected {
                database.insertStateRow(sealedDigest = "g".repeat(64))
            }
            expectSqlRejected { database.insertStateRow(generation = 0L) }
            expectSqlRejected { database.insertStateRow(generation = -1L) }
            expectSqlRejected {
                database.insertStateRow(generationText = "not-an-integer")
            }
            expectSqlRejected {
                database.insertStateRow(
                    sealed = ByteArray(MAX_SEALED_STATE_BYTES + 1) { 0x5a.toByte() },
                )
            }
            assertEquals(empty, database.dataSnapshot())

            val stateScope = digest(1)
            val stateGeneration = 1L
            val stateDigest = digest(2)
            val stateSealed = opaque(1)
            database.insertStateRow(
                scopeDigest = stateScope,
                generation = stateGeneration,
                sealedDigest = stateDigest,
                sealed = stateSealed,
            )
            assertStoredState(
                database,
                stateScope,
                stateGeneration,
                stateDigest,
                stateSealed,
            )
            val withState = database.dataSnapshot()

            expectSqlRejected {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(1),
                    generation = stateGeneration + 1,
                    stateDigest = stateDigest,
                )
            }
            expectSqlRejected {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(1),
                    generation = stateGeneration,
                    stateDigest = digest(99),
                )
            }
            expectSqlRejected {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(1),
                    generationText = "1.5",
                )
            }
            expectSqlRejected {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(1),
                    generation = 0L,
                )
            }
            expectSqlRejected {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(1),
                    generation = -1L,
                )
            }
            expectSqlRejected {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(1),
                    envelope = ByteArray(MAX_OUTBOX_ENVELOPE_BYTES + 1) { 0x5a.toByte() },
                )
            }
            assertEquals(withState, database.dataSnapshot())

            expectSqlRejected {
                database.insertInboxRow(
                    recordId = fixtureId(2),
                    generation = stateGeneration + 1,
                    stateDigest = stateDigest,
                )
            }
            expectSqlRejected {
                database.insertInboxRow(
                    recordId = fixtureId(2),
                    generation = stateGeneration,
                    stateDigest = digest(99),
                )
            }
            expectSqlRejected {
                database.insertInboxRow(
                    recordId = fixtureId(2),
                    generationText = "not-an-integer",
                )
            }
            expectSqlRejected {
                database.insertInboxRow(
                    recordId = fixtureId(2),
                    generation = 0L,
                )
            }
            expectSqlRejected {
                database.insertInboxRow(
                    recordId = fixtureId(2),
                    sealed = ByteArray(MAX_INBOX_SEALED_BYTES + 1) { 0x5a.toByte() },
                )
            }
            assertEquals(withState, database.dataSnapshot())
        }
    }

    @Test
    fun immutableRowMutationsAndInsertOrReplaceAreRejectedWithoutChangingRows() {
        withInitializedJournal(File(root, "immutability.sqlite")) { database ->
            val stateScope = digest(1)
            val stateDigest = digest(2)
            val stateSealed = opaque(1)
            val outboxId = fixtureId(1)
            val envelope = opaque(2)
            val envelopeDigest = digest(3)
            val inboxId = fixtureId(2)
            val recordDigest = digest(4)
            val inboxSealed = opaque(3)

            database.insertStateRow(
                scopeDigest = stateScope,
                generation = 1L,
                sealedDigest = stateDigest,
                sealed = stateSealed,
            )
            database.insertOutboxRow(
                clientMessageId = outboxId,
                generation = 1L,
                stateDigest = stateDigest,
                envelopeDigest = envelopeDigest,
                envelope = envelope,
            )
            database.insertInboxRow(
                recordId = inboxId,
                generation = 1L,
                stateDigest = stateDigest,
                recordDigest = recordDigest,
                sealed = inboxSealed,
            )
            assertStoredState(database, stateScope, 1L, stateDigest, stateSealed)
            assertStoredOutbox(database, outboxId, 1L, stateDigest, envelopeDigest, envelope)
            assertStoredInbox(database, inboxId, 1L, stateDigest, recordDigest, inboxSealed)
            val baseline = database.dataSnapshot()

            expectSqlRejected {
                database.updateStateRow(
                    generation = 2L,
                    scopeDigest = digest(77),
                    sealedDigest = stateDigest,
                    sealed = stateSealed,
                )
            }
            assertEquals(baseline, database.dataSnapshot())

            expectSqlRejected {
                database.compileStatement("DELETE FROM pair_state WHERE id = ?").use { statement ->
                    statement.bindLong(1, 1L)
                    statement.executeUpdateDelete()
                }
            }
            assertEquals(baseline, database.dataSnapshot())

            expectSqlRejected {
                database.compileStatement(
                    "INSERT OR REPLACE INTO pair_state " +
                        "(id, scope_digest, generation, sealed_digest, sealed) " +
                        "VALUES (1, ?, ?, ?, ?)",
                ).use { statement ->
                    statement.bindString(1, stateScope)
                    statement.bindLong(2, 1L)
                    statement.bindString(3, stateDigest)
                    statement.bindBlob(4, opaque(101))
                    statement.executeInsert()
                }
            }
            assertEquals(baseline, database.dataSnapshot())

            expectSqlRejected {
                database.compileStatement(
                    "UPDATE outbox SET envelope = ? " +
                        "WHERE pair_id = ? AND client_message_id = ?",
                ).use { statement ->
                    statement.bindBlob(1, opaque(102))
                    statement.bindLong(2, 1L)
                    statement.bindString(3, outboxId)
                    statement.executeUpdateDelete()
                }
            }
            assertEquals(baseline, database.dataSnapshot())

            expectSqlRejected {
                database.compileStatement(
                    "DELETE FROM outbox WHERE pair_id = ? AND client_message_id = ?",
                ).use { statement ->
                    statement.bindLong(1, 1L)
                    statement.bindString(2, outboxId)
                    statement.executeUpdateDelete()
                }
            }
            assertEquals(baseline, database.dataSnapshot())

            expectSqlRejected {
                database.compileStatement(
                    "INSERT OR REPLACE INTO outbox " +
                        "(pair_id, client_message_id, generation, state_digest, " +
                        "envelope_digest, envelope) VALUES (1, ?, ?, ?, ?, ?)",
                ).use { statement ->
                    statement.bindString(1, outboxId)
                    statement.bindLong(2, 1L)
                    statement.bindString(3, stateDigest)
                    statement.bindString(4, digest(103))
                    statement.bindBlob(5, opaque(103))
                    statement.executeInsert()
                }
            }
            assertEquals(baseline, database.dataSnapshot())

            expectSqlRejected {
                database.compileStatement(
                    "UPDATE inbox SET sealed = ? WHERE pair_id = ? AND record_id = ?",
                ).use { statement ->
                    statement.bindBlob(1, opaque(104))
                    statement.bindLong(2, 1L)
                    statement.bindString(3, inboxId)
                    statement.executeUpdateDelete()
                }
            }
            assertEquals(baseline, database.dataSnapshot())

            expectSqlRejected {
                database.compileStatement(
                    "DELETE FROM inbox WHERE pair_id = ? AND record_id = ?",
                ).use { statement ->
                    statement.bindLong(1, 1L)
                    statement.bindString(2, inboxId)
                    statement.executeUpdateDelete()
                }
            }
            assertEquals(baseline, database.dataSnapshot())

            expectSqlRejected {
                database.compileStatement(
                    "INSERT OR REPLACE INTO inbox " +
                        "(pair_id, record_id, generation, state_digest, record_digest, sealed) " +
                        "VALUES (1, ?, ?, ?, ?, ?)",
                ).use { statement ->
                    statement.bindString(1, inboxId)
                    statement.bindLong(2, 1L)
                    statement.bindString(3, stateDigest)
                    statement.bindString(4, digest(105))
                    statement.bindBlob(5, opaque(105))
                    statement.executeInsert()
                }
            }
            assertEquals(baseline, database.dataSnapshot())

            assertStoredState(database, stateScope, 1L, stateDigest, stateSealed)
            assertStoredOutbox(database, outboxId, 1L, stateDigest, envelopeDigest, envelope)
            assertStoredInbox(database, inboxId, 1L, stateDigest, recordDigest, inboxSealed)
        }
    }

    @Test
    fun monotonicGenerationRowCapsAndMaxGenerationGuardHoldWithoutChangingExistingRows() {
        withInitializedJournal(File(root, "monotonic.sqlite")) { database ->
            val scopeDigest = digest(1)
            val stateDigest1 = digest(2)
            val stateSealed1 = opaque(1)
            database.insertStateRow(scopeDigest, 1L, stateDigest1, stateSealed1)
            assertStoredState(database, scopeDigest, 1L, stateDigest1, stateSealed1)
            val initial = database.dataSnapshot()

            expectSqlRejected {
                database.updateStateRow(1L, scopeDigest, stateDigest1, stateSealed1)
            }
            expectSqlRejected {
                database.updateStateRow(3L, scopeDigest, stateDigest1, stateSealed1)
            }
            expectSqlRejected {
                database.updateStateRow(0L, scopeDigest, stateDigest1, stateSealed1)
            }
            expectSqlRejected {
                database.updateStateRow(-1L, scopeDigest, stateDigest1, stateSealed1)
            }
            expectSqlRejected {
                database.updateStateRow(1L, scopeDigest, stateDigest1, opaque(50))
            }
            assertEquals(initial, database.dataSnapshot())

            val stateDigest2 = digest(20)
            val stateSealed2 = opaque(20)
            assertEquals(
                1,
                database.updateStateRow(2L, scopeDigest, stateDigest2, stateSealed2),
            )
            assertStoredState(database, scopeDigest, 2L, stateDigest2, stateSealed2)
            val atTwo = database.dataSnapshot()
            expectSqlRejected {
                database.updateStateRow(2L, scopeDigest, stateDigest2, stateSealed2)
            }
            expectSqlRejected {
                database.updateStateRow(4L, scopeDigest, stateDigest2, stateSealed2)
            }
            expectSqlRejected {
                database.updateStateRow(1L, scopeDigest, stateDigest2, stateSealed2)
            }
            assertEquals(atTwo, database.dataSnapshot())

            val stateDigest3 = digest(21)
            val stateSealed3 = opaque(21)
            assertEquals(
                1,
                database.updateStateRow(3L, scopeDigest, stateDigest3, stateSealed3),
            )
            assertStoredState(database, scopeDigest, 3L, stateDigest3, stateSealed3)
        }

        withInitializedJournal(File(root, "max-generation.sqlite")) { database ->
            val scopeDigest = digest(1)
            val beforeMax = MAX_SQLITE_GENERATION - 1
            val stateDigest1 = digest(2)
            val stateSealed1 = opaque(3)
            database.insertStateRow(scopeDigest, beforeMax, stateDigest1, stateSealed1)
            assertStoredState(database, scopeDigest, beforeMax, stateDigest1, stateSealed1)

            val stateDigestMax = digest(4)
            val stateSealedMax = opaque(4)
            assertEquals(
                1,
                database.updateStateRow(
                    MAX_SQLITE_GENERATION,
                    scopeDigest,
                    stateDigestMax,
                    stateSealedMax,
                ),
            )
            assertStoredState(
                database,
                scopeDigest,
                MAX_SQLITE_GENERATION,
                stateDigestMax,
                stateSealedMax,
            )
            val atMax = database.dataSnapshot()
            expectSqlRejected {
                database.updateStateRow(
                    MAX_SQLITE_GENERATION,
                    scopeDigest,
                    stateDigestMax,
                    stateSealedMax,
                )
            }
            expectSqlRejected {
                database.updateStateRow(
                    Long.MIN_VALUE,
                    scopeDigest,
                    stateDigestMax,
                    stateSealedMax,
                )
            }
            expectSqlRejected {
                database.updateStateRow(
                    MAX_SQLITE_GENERATION,
                    scopeDigest,
                    digest(5),
                    opaque(5),
                )
            }
            assertEquals(atMax, database.dataSnapshot())
        }

        withInitializedJournal(File(root, "row-caps.sqlite")) { database ->
            val scopeDigest = digest(1)
            val stateDigest = digest(2)
            val stateSealed = opaque(1)
            database.insertStateRow(scopeDigest, 1L, stateDigest, stateSealed)

            for (n in 1..MAX_OUTBOX_ROWS_PER_PAIR) {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(n),
                    generation = 1L,
                    stateDigest = stateDigest,
                    envelopeDigest = digest(200 + n),
                    envelope = opaque(100 + n),
                )
            }
            assertEquals(MAX_OUTBOX_ROWS_PER_PAIR.toLong(), database.rowCount("outbox"))
            val outboxFull = database.dataSnapshot()
            assertStoredOutbox(
                database,
                fixtureId(1),
                1L,
                stateDigest,
                digest(201),
                opaque(101),
            )
            assertStoredOutbox(
                database,
                fixtureId(MAX_OUTBOX_ROWS_PER_PAIR),
                1L,
                stateDigest,
                digest(200 + MAX_OUTBOX_ROWS_PER_PAIR),
                opaque(100 + MAX_OUTBOX_ROWS_PER_PAIR),
            )
            expectSqlRejected {
                database.insertOutboxRow(
                    clientMessageId = fixtureId(MAX_OUTBOX_ROWS_PER_PAIR + 1),
                    generation = 1L,
                    stateDigest = stateDigest,
                    envelopeDigest = digest(250),
                    envelope = opaque(250),
                )
            }
            assertEquals(outboxFull, database.dataSnapshot())
            assertEquals(MAX_OUTBOX_ROWS_PER_PAIR.toLong(), database.rowCount("outbox"))

            for (n in 1..MAX_INBOX_ROWS_PER_PAIR) {
                database.insertInboxRow(
                    recordId = fixtureId(1000 + n),
                    generation = 1L,
                    stateDigest = stateDigest,
                    recordDigest = digest(300 + n),
                    sealed = opaque(300 + n),
                )
            }
            assertEquals(MAX_INBOX_ROWS_PER_PAIR.toLong(), database.rowCount("inbox"))
            val bothFull = database.dataSnapshot()
            assertStoredInbox(
                database,
                fixtureId(1001),
                1L,
                stateDigest,
                digest(301),
                opaque(301),
            )
            assertStoredInbox(
                database,
                fixtureId(1000 + MAX_INBOX_ROWS_PER_PAIR),
                1L,
                stateDigest,
                digest(300 + MAX_INBOX_ROWS_PER_PAIR),
                opaque(300 + MAX_INBOX_ROWS_PER_PAIR),
            )
            expectSqlRejected {
                database.insertInboxRow(
                    recordId = fixtureId(2000),
                    generation = 1L,
                    stateDigest = stateDigest,
                    recordDigest = digest(400),
                    sealed = opaque(400),
                )
            }
            assertEquals(bothFull, database.dataSnapshot())
            assertEquals(MAX_INBOX_ROWS_PER_PAIR.toLong(), database.rowCount("inbox"))
            assertStoredState(database, scopeDigest, 1L, stateDigest, stateSealed)
        }
    }
}
