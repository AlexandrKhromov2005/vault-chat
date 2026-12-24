package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteStatement
import androidx.test.core.app.ApplicationProvider
import java.io.File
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

private const val MAX_SEALED_STATE_BYTES = 1024 * 1024
private const val MAX_INBOX_SEALED_BYTES = 1024 * 1024
private const val MAX_INBOX_ROWS_PER_PAIR = 16
private const val INBOX_REJECTED = "pair state journal inbox unavailable"
private const val ZERO_DIGEST =
    "0000000000000000000000000000000000000000000000000000000000000000"
private const val NIL_UUID = "00000000-0000-0000-0000-000000000000"
private const val INBOX_NO_UPDATE_SQL =
    "CREATE TRIGGER inbox_no_update BEFORE UPDATE ON inbox " +
        "BEGIN SELECT RAISE(ABORT, 'immutable inbox row'); END"
private val VALID_SCOPE = "0123456789abcdef".repeat(4)
private val OTHER_SCOPE = "fedcba9876543210".repeat(4)

private fun fixtureId(n: Int): String = n.toString(16).padStart(8, '0') +
    "-0000-4000-8000-" + n.toString(16).padStart(12, '0')

private fun opaque(tag: Int, size: Int = 64): ByteArray =
    ByteArray(size) { index -> ((tag * 37 + index * 11 + (index ushr 8)) and 0xff).toByte() }

private fun pragmaInt(database: SQLiteDatabase, sql: String): Int =
    database.rawQuery(sql, null).use { cursor ->
        check(cursor.moveToFirst() && cursor.getType(0) == Cursor.FIELD_TYPE_INTEGER && cursor.count == 1)
        cursor.getInt(0)
    }

private fun openConfiguredJournal(file: File): SQLiteDatabase {
    val parent = file.parentFile
    if (parent != null && !parent.isDirectory && !parent.mkdirs()) {
        throw AssertionError("could not create test database directory")
    }
    val database = SQLiteDatabase.openOrCreateDatabase(file, null)
    try {
        val pragmas = listOf(
            "PRAGMA foreign_keys = ON" to 1,
            "PRAGMA recursive_triggers = ON" to 1,
            "PRAGMA ignore_check_constraints = OFF" to 0,
            "PRAGMA writable_schema = OFF" to 0,
        )
        for ((sql, expected) in pragmas) {
            database.execSQL(sql)
            check(pragmaInt(database, sql.substringBefore(" = ")) == expected)
        }
    } catch (e: Throwable) {
        database.close()
        throw e
    }
    return database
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

private fun <T> withOpenJournal(file: File, block: (SQLiteDatabase) -> T): T {
    val database = openConfiguredJournal(file)
    try {
        return block(database)
    } finally {
        database.close()
    }
}

private fun initializeJournal(database: SQLiteDatabase, sealed: ByteArray, scope: String = VALID_SCOPE) =
    inTransaction(database) {
        PairStateJournalSchema.create(database)
        PairStateJournalRows.initialize(database, scope, sealed)
    }

private fun validateSchema(database: SQLiteDatabase) = inTransaction(database) {
    PairStateJournalSchema.validate(database)
    assertEquals(1, pragmaInt(database, "PRAGMA foreign_keys"))
    assertEquals(1, pragmaInt(database, "PRAGMA recursive_triggers"))
    assertEquals(0, pragmaInt(database, "PRAGMA ignore_check_constraints"))
    assertEquals(0, pragmaInt(database, "PRAGMA writable_schema"))
}

private fun assertState(database: SQLiteDatabase, generation: Long, sealed: ByteArray, scope: String = VALID_SCOPE) {
    val state = inTransaction(database) {
        PairStateJournalRows.readState(database, scope)
    }
    assertEquals(generation, state.generation)
    assertEquals(scope, state.scopeDigest)
    assertEquals(DeviceIdentityCrypto.sha256Hex(sealed), state.sealedDigest)
    assertArrayEquals(sealed, state.copySealed())
}

private fun commitState(
    database: SQLiteDatabase, generation: Long, expected: ByteArray, id: String,
    next: ByteArray, inboxRecord: ByteArray, scope: String = VALID_SCOPE,
) = PairStateJournalInbox.commit(database, scope, generation, expected, id, next, inboxRecord)

private fun readInbox(database: SQLiteDatabase, id: String): PairStateJournalInbox.InboxRecord =
    PairStateJournalInbox.readCommitted(database, VALID_SCOPE, id) ?: error("missing inbox row $id")

private fun expectInboxRejected(block: () -> Unit) {
    try {
        block()
    } catch (failure: PairStateJournalInboxException) {
        assertEquals(INBOX_REJECTED, failure.message)
        assertNull(failure.cause)
        return
    }
    fail("expected PairStateJournalInboxException")
}

private fun inboxCount(database: SQLiteDatabase): Long =
    database.rawQuery("SELECT COUNT(*) FROM inbox WHERE pair_id = 1", null).use { cursor ->
        check(cursor.moveToFirst() && cursor.getType(0) == Cursor.FIELD_TYPE_INTEGER)
        cursor.getLong(0)
    }

private fun SQLiteStatement.bindValue(index: Int, value: Any) {
    when (value) {
        is Long -> bindLong(index, value)
        is String -> bindString(index, value)
        is ByteArray -> bindBlob(index, value)
        else -> error("unsupported test SQL binding")
    }
}

private fun corruptInboxRow(
    database: SQLiteDatabase, id: String, generation: Any,
    stateDigest: Any, recordDigest: Any, sealed: Any,
) {
    check(!database.inTransaction())
    database.beginTransaction()
    try {
        database.execSQL("DROP TRIGGER inbox_no_update")
        database.execSQL("PRAGMA ignore_check_constraints = ON")
        database.compileStatement(
            "UPDATE inbox SET generation = ?, state_digest = ?, record_digest = ?, sealed = ? " +
                "WHERE pair_id = 1 AND record_id = ?",
        ).use { statement ->
            statement.bindValue(1, generation)
            statement.bindValue(2, stateDigest)
            statement.bindValue(3, recordDigest)
            statement.bindValue(4, sealed)
            statement.bindString(5, id)
            assertEquals(1, statement.executeUpdateDelete())
        }
        database.execSQL("PRAGMA ignore_check_constraints = OFF")
        assertEquals(0, pragmaInt(database, "PRAGMA ignore_check_constraints"))
        database.execSQL(INBOX_NO_UPDATE_SQL)
        database.setTransactionSuccessful()
    } finally {
        database.execSQL("PRAGMA ignore_check_constraints = OFF")
        database.endTransaction()
    }
    validateSchema(database)
}

@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairStateJournalInboxTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val root = File(context.noBackupFilesDir, "pair-state-journal-inbox-test-${System.nanoTime()}")

    @After
    fun tearDown() {
        root.deleteRecursively()
    }

    private fun withJournal(name: String, initial: ByteArray, block: (SQLiteDatabase) -> Unit) {
        withOpenJournal(File(root, name)) { database ->
            initializeJournal(database, initial)
            block(database)
        }
    }

    @Test
    fun commitPersistsGen2ExactSealedRecordAndReadCommittedAfterReopen() {
        val file = File(root, "commit-reopen.sqlite")
        val (initial, next, record) = Triple(opaque(1), opaque(2, 96), opaque(3, 128))
        val id = fixtureId(1)
        withOpenJournal(file) { database ->
            initializeJournal(database, initial)
            assertState(database, 1L, initial)
            commitState(database, 1L, initial, id, next, record)
            assertFalse(database.inTransaction())
        }
        withOpenJournal(file) { database ->
            assertState(database, 2L, next)
            val inbox = readInbox(database, id)
            assertEquals(2L, inbox.generation)
            assertEquals(DeviceIdentityCrypto.sha256Hex(next), inbox.stateDigest)
            assertEquals(DeviceIdentityCrypto.sha256Hex(record), inbox.recordDigest)
            assertArrayEquals(record, inbox.copySealed())
            assertEquals(1L, inboxCount(database))
        }
    }

    @Test
    fun copiesAreIsolatedAndHistoricalRecordSurvivesLaterGeneration() {
        val (initial, firstNext, firstRecord) = Triple(opaque(10), opaque(11, 96), opaque(12, 128))
        val firstId = fixtureId(1)
        val expectedRecord = firstRecord.copyOf()
        withJournal("copies-retry.sqlite", initial) { database ->
            val expectedInput = initial.copyOf()
            val nextInput = firstNext.copyOf()
            val recordInput = firstRecord.copyOf()
            commitState(database, 1L, expectedInput, firstId, nextInput, recordInput)
            expectedInput.fill(0x11)
            nextInput.fill(0x22)
            recordInput.fill(0x33)
            assertState(database, 2L, firstNext)
            val firstCopy = readInbox(database, firstId).copySealed()
            assertArrayEquals(expectedRecord, firstCopy)
            firstCopy.fill(0x44)
            assertArrayEquals(expectedRecord, readInbox(database, firstId).copySealed())
            val (secondNext, secondRecord) = opaque(13, 80) to opaque(14, 100)
            commitState(database, 2L, firstNext, fixtureId(2), secondNext, secondRecord)
            assertState(database, 3L, secondNext)
            val older = readInbox(database, firstId)
            assertEquals(2L, older.generation)
            assertEquals(DeviceIdentityCrypto.sha256Hex(firstNext), older.stateDigest)
            assertArrayEquals(expectedRecord, older.copySealed())
            assertNull(PairStateJournalInbox.readCommitted(database, VALID_SCOPE, fixtureId(999)))
        }
    }

    @Test
    fun validationRejectsInvalidScopeGenerationIdsBoundsOldBytesAndSameNext() {
        val (initial, next, record) = Triple(opaque(20), opaque(21, 80), opaque(22, 96))
        val id = fixtureId(1)
        withJournal("validation.sqlite", initial) { database ->
            fun attempt(
                scope: String = VALID_SCOPE, generation: Long = 1L, expected: ByteArray = initial,
                recordId: String = id, nextSealed: ByteArray = next, inboxRecord: ByteArray = record,
            ) = commitState(database, generation, expected, recordId, nextSealed, inboxRecord, scope)

            expectInboxRejected { attempt(nextSealed = initial) }
            expectInboxRejected { attempt(scope = OTHER_SCOPE) }
            listOf(ZERO_DIGEST, VALID_SCOPE.uppercase(), VALID_SCOPE.dropLast(1), VALID_SCOPE.replace('a', 'g'))
                .forEach { badScope ->
                    expectInboxRejected { attempt(scope = badScope) }
                    expectInboxRejected { PairStateJournalInbox.readCommitted(database, badScope, id) }
                }
            listOf(0L, -1L, Long.MAX_VALUE).forEach { badGeneration ->
                expectInboxRejected { attempt(generation = badGeneration) }
            }
            listOf(NIL_UUID, fixtureId(0xabc).uppercase(), id.replace("-", ""), id.dropLast(1), id.replaceFirst('-', 'g'))
                .forEach { badId ->
                    expectInboxRejected { attempt(recordId = badId) }
                    expectInboxRejected { PairStateJournalInbox.readCommitted(database, VALID_SCOPE, badId) }
                }
            listOf(ByteArray(0), ByteArray(MAX_SEALED_STATE_BYTES + 1)).forEach { badSealed ->
                expectInboxRejected { attempt(expected = badSealed) }
                expectInboxRejected { attempt(nextSealed = badSealed) }
            }
            listOf(ByteArray(0), ByteArray(MAX_INBOX_SEALED_BYTES + 1)).forEach { badRecord ->
                expectInboxRejected { attempt(inboxRecord = badRecord) }
            }
            assertState(database, 1L, initial)
            assertEquals(0L, inboxCount(database))
            assertNull(PairStateJournalInbox.readCommitted(database, VALID_SCOPE, id))
            val (committedNext, committedRecord) = opaque(24, 96) to opaque(25, 128)
            commitState(database, 1L, initial, id, committedNext, committedRecord)
            assertState(database, 2L, committedNext)
            expectInboxRejected {
                attempt(generation = 1L, recordId = fixtureId(2), nextSealed = opaque(26))
            }
            expectInboxRejected {
                attempt(generation = 2L, expected = initial, recordId = fixtureId(2), nextSealed = opaque(27))
            }
            assertState(database, 2L, committedNext)
            assertEquals(1L, inboxCount(database))
        }
    }

    @Test
    fun duplicateIdFailsAtInsertAfterStateUpdateAndRollsBack() {
        val (initial, next, record) = Triple(opaque(30), opaque(31, 96), opaque(32, 128))
        withJournal("duplicate-rollback.sqlite", initial) { database ->
            commitState(database, 1L, initial, fixtureId(1), next, record)
            expectInboxRejected {
                commitState(database, 2L, next, fixtureId(1), opaque(33, 88), opaque(34, 112))
            }
            assertFalse(database.inTransaction())
            assertState(database, 2L, next)
            assertEquals(1L, inboxCount(database))
            val stored = readInbox(database, fixtureId(1))
            assertEquals(2L, stored.generation)
            assertEquals(DeviceIdentityCrypto.sha256Hex(next), stored.stateDigest)
            assertEquals(DeviceIdentityCrypto.sha256Hex(record), stored.recordDigest)
            assertArrayEquals(record, stored.copySealed())
        }
    }

    @Test
    fun inboxCapRollsBackAttemptedStateUpdateAtSixteenRows() {
        var state = opaque(40)
        withJournal("inbox-cap.sqlite", state) { database ->
            for (n in 1..MAX_INBOX_ROWS_PER_PAIR) {
                val next = opaque(40 + n, 64 + n)
                commitState(database, n.toLong(), state, fixtureId(n), next, opaque(100 + n, 80))
                state = next
            }
            assertEquals(MAX_INBOX_ROWS_PER_PAIR.toLong(), inboxCount(database))
            assertState(database, (MAX_INBOX_ROWS_PER_PAIR + 1).toLong(), state)
            expectInboxRejected {
                commitState(
                    database, (MAX_INBOX_ROWS_PER_PAIR + 1).toLong(), state,
                    fixtureId(MAX_INBOX_ROWS_PER_PAIR + 1), opaque(60), opaque(61, 96),
                )
            }
            assertFalse(database.inTransaction())
            assertState(database, (MAX_INBOX_ROWS_PER_PAIR + 1).toLong(), state)
            assertEquals(MAX_INBOX_ROWS_PER_PAIR.toLong(), inboxCount(database))
            assertNull(PairStateJournalInbox.readCommitted(database, VALID_SCOPE, fixtureId(17)))
            val last = readInbox(database, fixtureId(MAX_INBOX_ROWS_PER_PAIR))
            assertEquals(17L, last.generation)
            assertEquals(DeviceIdentityCrypto.sha256Hex(state), last.stateDigest)
            assertArrayEquals(opaque(100 + MAX_INBOX_ROWS_PER_PAIR, 80), last.copySealed())
        }
    }

    @Test
    fun nestedCommitAndReadCommittedRejectWithoutChangingCallerTransaction() {
        val (initial, markerRecord) = opaque(70) to opaque(71, 96)
        withJournal("nested.sqlite", initial) { database ->
            val markerId = fixtureId(9)
            database.beginTransaction()
            try {
                database.compileStatement(
                    "INSERT INTO inbox (pair_id, record_id, generation, state_digest, record_digest, sealed) " +
                        "VALUES (1, ?, 1, ?, ?, ?)",
                ).use { statement ->
                    statement.bindString(1, markerId)
                    statement.bindString(2, DeviceIdentityCrypto.sha256Hex(initial))
                    statement.bindString(3, DeviceIdentityCrypto.sha256Hex(markerRecord))
                    statement.bindBlob(4, markerRecord)
                    assertTrue(statement.executeInsert() != -1L)
                }
                assertTrue(database.inTransaction())
                expectInboxRejected { commitState(database, 1L, initial, fixtureId(1), opaque(72), opaque(73)) }
                assertTrue(database.inTransaction())
                expectInboxRejected { PairStateJournalInbox.readCommitted(database, VALID_SCOPE, markerId) }
                assertTrue(database.inTransaction())
                assertEquals(1L, inboxCount(database))
            } finally {
                database.endTransaction()
            }
            assertFalse(database.inTransaction())
            assertEquals(0L, inboxCount(database))
            assertNull(PairStateJournalInbox.readCommitted(database, VALID_SCOPE, markerId))
            assertState(database, 1L, initial)
        }
    }

    @Test
    fun corruptInboxRowFailsClosedAfterExactSchemaRestore() {
        val (initial, next, record) = Triple(opaque(80), opaque(81, 96), opaque(82, 128))
        withJournal("corrupt-inbox.sqlite", initial) { database ->
            commitState(database, 1L, initial, fixtureId(1), next, record)
            val stateDigest = DeviceIdentityCrypto.sha256Hex(next)
            val recordDigest = DeviceIdentityCrypto.sha256Hex(record)
            fun corruptAndExpectRejected(generation: Any, state: Any, recordHash: Any, payload: Any) {
                corruptInboxRow(database, fixtureId(1), generation, state, recordHash, payload)
                expectInboxRejected { PairStateJournalInbox.readCommitted(database, VALID_SCOPE, fixtureId(1)) }
                assertFalse(database.inTransaction())
            }
            corruptAndExpectRejected(3L, stateDigest, recordDigest, record)
            corruptAndExpectRejected("not-an-integer", stateDigest, recordDigest, record)
            corruptAndExpectRejected(2L, "A".repeat(64), recordDigest, record)
            corruptAndExpectRejected(2L, ZERO_DIGEST, recordDigest, record)
            corruptAndExpectRejected(2L, stateDigest, ZERO_DIGEST, record)
            corruptAndExpectRejected(2L, stateDigest, recordDigest, ByteArray(MAX_INBOX_SEALED_BYTES + 1) { 0x5a })
            corruptAndExpectRejected(2L, stateDigest, recordDigest, "malformed-sealed-text")
            corruptAndExpectRejected(2L, stateDigest, recordDigest, ByteArray(0))
        }
    }
}
