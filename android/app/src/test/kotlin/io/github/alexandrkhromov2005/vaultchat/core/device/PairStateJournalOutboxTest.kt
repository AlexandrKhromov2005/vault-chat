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
private const val MAX_OUTBOX_ENVELOPE_BYTES = 64 * 1024
private const val MAX_OUTBOX_ROWS_PER_PAIR = 16
private const val OUTBOX_REJECTED = "pair state journal outbox unavailable"
private const val ZERO_DIGEST =
    "0000000000000000000000000000000000000000000000000000000000000000"
private const val NIL_UUID = "00000000-0000-0000-0000-000000000000"
private const val OUTBOX_NO_UPDATE_SQL =
    "CREATE TRIGGER outbox_no_update BEFORE UPDATE ON outbox " +
        "BEGIN SELECT RAISE(ABORT, 'immutable outbox row'); END"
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
    next: ByteArray, envelope: ByteArray, scope: String = VALID_SCOPE,
) = PairStateJournalOutbox.commit(database, scope, generation, expected, id, next, envelope)

private fun readOutbox(database: SQLiteDatabase, id: String): PairStateJournalOutbox.OutboxRecord =
    PairStateJournalOutbox.readCommitted(database, VALID_SCOPE, id) ?: error("missing outbox row $id")

private fun expectOutboxRejected(block: () -> Unit) {
    try {
        block()
    } catch (failure: PairStateJournalOutboxException) {
        assertEquals(OUTBOX_REJECTED, failure.message)
        assertNull(failure.cause)
        return
    }
    fail("expected PairStateJournalOutboxException")
}

private fun outboxCount(database: SQLiteDatabase): Long =
    database.rawQuery("SELECT COUNT(*) FROM outbox WHERE pair_id = 1", null).use { cursor ->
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

private fun corruptOutboxRow(
    database: SQLiteDatabase, id: String, generation: Any,
    stateDigest: Any, envelopeDigest: Any, envelope: Any,
) {
    check(!database.inTransaction())
    database.beginTransaction()
    try {
        database.execSQL("DROP TRIGGER outbox_no_update")
        database.execSQL("PRAGMA ignore_check_constraints = ON")
        database.compileStatement(
            "UPDATE outbox SET generation = ?, state_digest = ?, envelope_digest = ?, envelope = ? " +
                "WHERE pair_id = 1 AND client_message_id = ?",
        ).use { statement ->
            statement.bindValue(1, generation)
            statement.bindValue(2, stateDigest)
            statement.bindValue(3, envelopeDigest)
            statement.bindValue(4, envelope)
            statement.bindString(5, id)
            assertEquals(1, statement.executeUpdateDelete())
        }
        database.execSQL("PRAGMA ignore_check_constraints = OFF")
        assertEquals(0, pragmaInt(database, "PRAGMA ignore_check_constraints"))
        database.execSQL(OUTBOX_NO_UPDATE_SQL)
        database.setTransactionSuccessful()
    } finally {
        database.execSQL("PRAGMA ignore_check_constraints = OFF")
        database.endTransaction()
    }
    validateSchema(database)
}

@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairStateJournalOutboxTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val root = File(context.noBackupFilesDir, "pair-state-journal-outbox-test-${System.nanoTime()}")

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
    fun commitPersistsGen2ExactEnvelopeAndReadCommittedAfterReopen() {
        val file = File(root, "commit-reopen.sqlite")
        val (initial, next, envelope) = Triple(opaque(1), opaque(2, 96), opaque(3, 128))
        val id = fixtureId(1)
        withOpenJournal(file) { database ->
            initializeJournal(database, initial)
            assertState(database, 1L, initial)
            commitState(database, 1L, initial, id, next, envelope)
            assertFalse(database.inTransaction())
        }
        withOpenJournal(file) { database ->
            assertState(database, 2L, next)
            val record = readOutbox(database, id)
            assertEquals(2L, record.generation)
            assertEquals(DeviceIdentityCrypto.sha256Hex(next), record.stateDigest)
            assertEquals(DeviceIdentityCrypto.sha256Hex(envelope), record.envelopeDigest)
            assertArrayEquals(envelope, record.copyEnvelope())
            assertEquals(1L, outboxCount(database))
        }
    }

    @Test
    fun copiesAreIsolatedAndRetryReadsExactBytesAfterLaterGeneration() {
        val (initial, firstNext, firstEnvelope) = Triple(opaque(10), opaque(11, 96), opaque(12, 128))
        val firstId = fixtureId(1)
        val expectedEnvelope = firstEnvelope.copyOf()
        withJournal("copies-retry.sqlite", initial) { database ->
            val expectedInput = initial.copyOf()
            val nextInput = firstNext.copyOf()
            val envelopeInput = firstEnvelope.copyOf()
            commitState(database, 1L, expectedInput, firstId, nextInput, envelopeInput)
            expectedInput.fill(0x11)
            nextInput.fill(0x22)
            envelopeInput.fill(0x33)
            assertState(database, 2L, firstNext)
            val firstCopy = readOutbox(database, firstId).copyEnvelope()
            assertArrayEquals(expectedEnvelope, firstCopy)
            firstCopy.fill(0x44)
            assertArrayEquals(expectedEnvelope, readOutbox(database, firstId).copyEnvelope())
            val (secondNext, secondEnvelope) = opaque(13, 80) to opaque(14, 100)
            commitState(database, 2L, firstNext, fixtureId(2), secondNext, secondEnvelope)
            assertState(database, 3L, secondNext)
            val older = readOutbox(database, firstId)
            assertEquals(2L, older.generation)
            assertEquals(DeviceIdentityCrypto.sha256Hex(firstNext), older.stateDigest)
            assertArrayEquals(expectedEnvelope, older.copyEnvelope())
            assertNull(PairStateJournalOutbox.readCommitted(database, VALID_SCOPE, fixtureId(999)))
        }
    }

    @Test
    fun validationRejectsStaleWrongBytesScopeInvalidIdsZeroOverflowBoundsAndSameNext() {
        val (initial, next, envelope) = Triple(opaque(20), opaque(21, 80), opaque(22, 96))
        val id = fixtureId(1)
        withJournal("validation.sqlite", initial) { database ->
            fun attempt(
                scope: String = VALID_SCOPE, generation: Long = 1L, expected: ByteArray = initial,
                clientMessageId: String = id, nextSealed: ByteArray = next, envelopeBytes: ByteArray = envelope,
            ) = commitState(database, generation, expected, clientMessageId, nextSealed, envelopeBytes, scope)

            expectOutboxRejected { attempt(nextSealed = initial) }
            expectOutboxRejected { attempt(scope = OTHER_SCOPE) }
            listOf(ZERO_DIGEST, VALID_SCOPE.uppercase(), VALID_SCOPE.dropLast(1), VALID_SCOPE.replace('a', 'g'))
                .forEach { badScope ->
                    expectOutboxRejected { attempt(scope = badScope) }
                    expectOutboxRejected { PairStateJournalOutbox.readCommitted(database, badScope, id) }
                }
            listOf(0L, -1L, Long.MAX_VALUE).forEach { badGeneration ->
                expectOutboxRejected { attempt(generation = badGeneration) }
            }
            listOf(NIL_UUID, fixtureId(0xabc).uppercase(), id.replace("-", ""), id.dropLast(1), id.replaceFirst('-', 'g'))
                .forEach { badId ->
                    expectOutboxRejected { attempt(clientMessageId = badId) }
                    expectOutboxRejected { PairStateJournalOutbox.readCommitted(database, VALID_SCOPE, badId) }
                }
            listOf(ByteArray(0), ByteArray(MAX_SEALED_STATE_BYTES + 1)).forEach { badSealed ->
                expectOutboxRejected { attempt(expected = badSealed) }
                expectOutboxRejected { attempt(nextSealed = badSealed) }
            }
            listOf(ByteArray(0), ByteArray(MAX_OUTBOX_ENVELOPE_BYTES + 1)).forEach { badEnvelope ->
                expectOutboxRejected { attempt(envelopeBytes = badEnvelope) }
            }
            assertState(database, 1L, initial)
            assertEquals(0L, outboxCount(database))
            assertNull(PairStateJournalOutbox.readCommitted(database, VALID_SCOPE, id))
            val (committedNext, committedEnvelope) = opaque(24, 96) to opaque(25, 128)
            commitState(database, 1L, initial, id, committedNext, committedEnvelope)
            assertState(database, 2L, committedNext)
            expectOutboxRejected {
                attempt(generation = 1L, clientMessageId = fixtureId(2), nextSealed = opaque(26))
            }
            expectOutboxRejected {
                attempt(generation = 2L, expected = initial, clientMessageId = fixtureId(2), nextSealed = opaque(27))
            }
            assertState(database, 2L, committedNext)
            assertEquals(1L, outboxCount(database))
        }
    }

    @Test
    fun duplicateIdFailsAtInsertAfterStateUpdateAndRollsBack() {
        val (initial, next, envelope) = Triple(opaque(30), opaque(31, 96), opaque(32, 128))
        withJournal("duplicate-rollback.sqlite", initial) { database ->
            commitState(database, 1L, initial, fixtureId(1), next, envelope)
            expectOutboxRejected {
                commitState(database, 2L, next, fixtureId(1), opaque(33, 88), opaque(34, 112))
            }
            assertFalse(database.inTransaction())
            assertState(database, 2L, next)
            assertEquals(1L, outboxCount(database))
            val record = readOutbox(database, fixtureId(1))
            assertEquals(2L, record.generation)
            assertEquals(DeviceIdentityCrypto.sha256Hex(next), record.stateDigest)
            assertEquals(DeviceIdentityCrypto.sha256Hex(envelope), record.envelopeDigest)
            assertArrayEquals(envelope, record.copyEnvelope())
        }
    }

    @Test
    fun outboxCapRollsBackAttemptedStateUpdateAtSixteenRows() {
        var state = opaque(40)
        withJournal("outbox-cap.sqlite", state) { database ->
            for (n in 1..MAX_OUTBOX_ROWS_PER_PAIR) {
                val next = opaque(40 + n, 64 + n)
                commitState(database, n.toLong(), state, fixtureId(n), next, opaque(100 + n, 80))
                state = next
            }
            assertEquals(MAX_OUTBOX_ROWS_PER_PAIR.toLong(), outboxCount(database))
            assertState(database, (MAX_OUTBOX_ROWS_PER_PAIR + 1).toLong(), state)
            expectOutboxRejected {
                commitState(
                    database, (MAX_OUTBOX_ROWS_PER_PAIR + 1).toLong(), state,
                    fixtureId(MAX_OUTBOX_ROWS_PER_PAIR + 1), opaque(60), opaque(61, 96),
                )
            }
            assertFalse(database.inTransaction())
            assertState(database, (MAX_OUTBOX_ROWS_PER_PAIR + 1).toLong(), state)
            assertEquals(MAX_OUTBOX_ROWS_PER_PAIR.toLong(), outboxCount(database))
            assertNull(PairStateJournalOutbox.readCommitted(database, VALID_SCOPE, fixtureId(17)))
            val last = readOutbox(database, fixtureId(MAX_OUTBOX_ROWS_PER_PAIR))
            assertEquals(17L, last.generation)
            assertEquals(DeviceIdentityCrypto.sha256Hex(state), last.stateDigest)
            assertArrayEquals(opaque(100 + MAX_OUTBOX_ROWS_PER_PAIR, 80), last.copyEnvelope())
        }
    }

    @Test
    fun nestedCommitAndReadCommittedRejectWithoutChangingCallerTransaction() {
        val (initial, markerEnvelope) = opaque(70) to opaque(71, 96)
        withJournal("nested.sqlite", initial) { database ->
            val markerId = fixtureId(9)
            database.beginTransaction()
            try {
                database.compileStatement(
                    "INSERT INTO outbox (pair_id, client_message_id, generation, state_digest, envelope_digest, envelope) " +
                        "VALUES (1, ?, 1, ?, ?, ?)",
                ).use { statement ->
                    statement.bindString(1, markerId)
                    statement.bindString(2, DeviceIdentityCrypto.sha256Hex(initial))
                    statement.bindString(3, DeviceIdentityCrypto.sha256Hex(markerEnvelope))
                    statement.bindBlob(4, markerEnvelope)
                    assertTrue(statement.executeInsert() != -1L)
                }
                assertTrue(database.inTransaction())
                expectOutboxRejected { commitState(database, 1L, initial, fixtureId(1), opaque(72), opaque(73)) }
                assertTrue(database.inTransaction())
                expectOutboxRejected { PairStateJournalOutbox.readCommitted(database, VALID_SCOPE, markerId) }
                assertTrue(database.inTransaction())
                assertEquals(1L, outboxCount(database))
            } finally {
                database.endTransaction()
            }
            assertFalse(database.inTransaction())
            assertEquals(0L, outboxCount(database))
            assertNull(PairStateJournalOutbox.readCommitted(database, VALID_SCOPE, markerId))
            assertState(database, 1L, initial)
        }
    }

    @Test
    fun corruptOutboxRowFailsClosedAfterExactSchemaRestore() {
        val (initial, next, envelope) = Triple(opaque(80), opaque(81, 96), opaque(82, 128))
        withJournal("corrupt-outbox.sqlite", initial) { database ->
            commitState(database, 1L, initial, fixtureId(1), next, envelope)
            val stateDigest = DeviceIdentityCrypto.sha256Hex(next)
            val envelopeDigest = DeviceIdentityCrypto.sha256Hex(envelope)
            fun corruptAndExpectRejected(generation: Any, state: Any, envelopeHash: Any, payload: Any) {
                corruptOutboxRow(database, fixtureId(1), generation, state, envelopeHash, payload)
                expectOutboxRejected { PairStateJournalOutbox.readCommitted(database, VALID_SCOPE, fixtureId(1)) }
                assertFalse(database.inTransaction())
            }
            corruptAndExpectRejected(3L, stateDigest, envelopeDigest, envelope)
            corruptAndExpectRejected("not-an-integer", stateDigest, envelopeDigest, envelope)
            corruptAndExpectRejected(2L, "A".repeat(64), envelopeDigest, envelope)
            corruptAndExpectRejected(2L, ZERO_DIGEST, envelopeDigest, envelope)
            corruptAndExpectRejected(2L, stateDigest, ZERO_DIGEST, envelope)
            corruptAndExpectRejected(2L, stateDigest, envelopeDigest, ByteArray(MAX_OUTBOX_ENVELOPE_BYTES + 1) { 0x5a })
            corruptAndExpectRejected(2L, stateDigest, envelopeDigest, "PAIR_STATE_PLAINTEXT_SENTINEL")
            corruptAndExpectRejected(2L, stateDigest, envelopeDigest, ByteArray(0))
        }
    }
}
