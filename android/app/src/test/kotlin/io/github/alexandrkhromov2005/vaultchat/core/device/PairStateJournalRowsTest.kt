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
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode

private const val MAX_SEALED_STATE_BYTES = 1024 * 1024
private const val ROWS_REJECTED = "pair state journal rows unavailable"
private const val ZERO_DIGEST =
    "0000000000000000000000000000000000000000000000000000000000000000"
private const val PLAINTEXT_SENTINEL = "PAIR_STATE_PLAINTEXT_SENTINEL"
private val VALID_SCOPE = "0123456789abcdef".repeat(4)
private val OTHER_SCOPE = "fedcba9876543210".repeat(4)

private fun opaque(tag: Int, size: Int = 64): ByteArray =
    ByteArray(size) { index -> ((tag * 37 + index * 11 + (index ushr 8)) and 0xff).toByte() }

private fun openConfiguredJournal(file: File): SQLiteDatabase {
    val parent = file.parentFile
    if (parent != null && !parent.isDirectory && !parent.mkdirs()) {
        throw AssertionError("could not create test database directory")
    }
    val database = SQLiteDatabase.openOrCreateDatabase(file, null)
    try {
        database.execSQL("PRAGMA foreign_keys = ON")
        database.execSQL("PRAGMA recursive_triggers = ON")
        database.execSQL("PRAGMA ignore_check_constraints = OFF")
        database.execSQL("PRAGMA writable_schema = OFF")
        check(pragmaInt(database, "PRAGMA foreign_keys") == 1)
        check(pragmaInt(database, "PRAGMA recursive_triggers") == 1)
        check(pragmaInt(database, "PRAGMA ignore_check_constraints") == 0)
        check(pragmaInt(database, "PRAGMA writable_schema") == 0)
    } catch (e: Throwable) {
        database.close()
        throw e
    }
    return database
}

private fun pragmaInt(database: SQLiteDatabase, sql: String): Int =
    database.rawQuery(sql, null).use { cursor ->
        check(cursor.moveToFirst() && cursor.getType(0) == Cursor.FIELD_TYPE_INTEGER && cursor.count == 1)
        cursor.getInt(0)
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

private fun createSchema(database: SQLiteDatabase) = inTransaction(database) {
    PairStateJournalSchema.create(database)
    PairStateJournalSchema.validate(database)
}

private fun initializeRow(database: SQLiteDatabase, scope: String, sealed: ByteArray) {
    inTransaction(database) { PairStateJournalRows.initialize(database, scope, sealed) }
}

private fun expectRowsRejected(block: () -> Unit): PairStateJournalRowsException =
    try {
        block()
        throw AssertionError("expected PairStateJournalRowsException")
    } catch (failure: PairStateJournalRowsException) {
        assertEquals(ROWS_REJECTED, failure.message)
        assertNull(failure.cause)
        failure
    }

private fun rejectedReadInCommittedTransaction(database: SQLiteDatabase, scope: String) =
    inTransaction(database) {
        PairStateJournalSchema.validate(database)
        expectRowsRejected { PairStateJournalRows.readState(database, scope) }
    }

private fun updateGenerationAndDigest(database: SQLiteDatabase, sealedDigest: String) {
    database.compileStatement(
        "UPDATE pair_state SET generation = generation + 1, sealed_digest = ? WHERE id = 1",
    ).use { statement ->
        statement.bindString(1, sealedDigest)
        assertEquals(1, statement.executeUpdateDelete())
    }
}

private fun rewriteSealedIgnoringChecks(
    database: SQLiteDatabase,
    sealedDigest: String,
    bindSealed: (SQLiteStatement) -> Unit,
) {
    check(!database.inTransaction())
    database.beginTransaction()
    try {
        database.execSQL("PRAGMA ignore_check_constraints = ON")
        database.compileStatement(
            "UPDATE pair_state SET generation = generation + 1, sealed = ?, sealed_digest = ? WHERE id = 1",
        ).use { statement ->
            bindSealed(statement)
            statement.bindString(2, sealedDigest)
            assertEquals(1, statement.executeUpdateDelete())
        }
        database.execSQL("PRAGMA ignore_check_constraints = OFF")
        check(pragmaInt(database, "PRAGMA ignore_check_constraints") == 0)
        database.setTransactionSuccessful()
    } finally {
        database.execSQL("PRAGMA ignore_check_constraints = OFF")
        database.endTransaction()
    }
}

private fun assertStoredState(
    database: SQLiteDatabase,
    generation: Long,
    sealedDigest: String,
    sealed: ByteArray,
) {
    database.rawQuery("SELECT generation, sealed_digest, sealed FROM pair_state WHERE id = 1", null).use { cursor ->
        assertTrue(cursor.moveToFirst())
        assertEquals(generation, cursor.getLong(0))
        assertEquals(sealedDigest, cursor.getString(1))
        assertArrayEquals(sealed, cursor.getBlob(2))
        assertFalse(cursor.moveToNext())
    }
}

private fun storedSealedShape(database: SQLiteDatabase): Pair<String, Long> =
    database.rawQuery("SELECT typeof(sealed), length(sealed) FROM pair_state WHERE id = 1", null)
        .use { cursor ->
            assertTrue(cursor.moveToFirst())
            val values = cursor.getString(0) to cursor.getLong(1)
            assertFalse(cursor.moveToNext())
            values
        }

@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairStateJournalRowsTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val root = File(
        context.noBackupFilesDir,
        "pair-state-journal-rows-test-${System.nanoTime()}",
    )

    @After
    fun tearDown() {
        root.deleteRecursively()
    }

    @Test
    fun initializeReadsExactGenerationOneAndReopens() {
        val file = File(root, "round-trip.sqlite")
        val sealed = opaque(1, 96)
        val digest = DeviceIdentityCrypto.sha256Hex(sealed)
        withOpenJournal(file) { database ->
            assertFalse(database.inTransaction())
            database.beginTransaction()
            try {
                PairStateJournalSchema.create(database)
                PairStateJournalSchema.validate(database)
                PairStateJournalRows.initialize(database, VALID_SCOPE, sealed)
                assertTrue(database.inTransaction())
                val state = PairStateJournalRows.readState(database, VALID_SCOPE)
                assertTrue(database.inTransaction())
                assertEquals(1L, state.generation)
                assertEquals(VALID_SCOPE, state.scopeDigest)
                assertEquals(digest, state.sealedDigest)
                assertArrayEquals(sealed, state.copySealed())
                database.setTransactionSuccessful()
            } finally {
                database.endTransaction()
            }
        }
        withOpenJournal(file) { database ->
            val state = inTransaction(database) {
                PairStateJournalSchema.validate(database)
                PairStateJournalRows.readState(database, VALID_SCOPE)
            }
            assertEquals(1L, state.generation)
            assertEquals(VALID_SCOPE, state.scopeDigest)
            assertEquals(digest, state.sealedDigest)
            assertArrayEquals(sealed, state.copySealed())
        }
    }

    @Test
    fun inputAndReturnedSealedArraysAreIsolatedCopies() {
        val file = File(root, "copies.sqlite")
        val original = opaque(2, 128)
        val expected = original.copyOf()
        withOpenJournal(file) { database ->
            inTransaction(database) {
                PairStateJournalSchema.create(database)
                PairStateJournalRows.initialize(database, VALID_SCOPE, original)
                original.fill(0x5a)
                assertArrayEquals(
                    expected,
                    PairStateJournalRows.readState(database, VALID_SCOPE).copySealed(),
                )
            }
        }
        withOpenJournal(file) { database ->
            val state = inTransaction(database) {
                PairStateJournalRows.readState(database, VALID_SCOPE)
            }
            val first = state.copySealed()
            assertArrayEquals(expected, first)
            first.fill(0x33)
            assertArrayEquals(expected, state.copySealed())
        }
    }

    @Test
    fun invalidScopesSizesDuplicatesScopeMismatchMissingRowAndOutsideTransactionReject() {
        val file = File(root, "rejections.sqlite")
        val sealed = opaque(3)
        val digest = DeviceIdentityCrypto.sha256Hex(sealed)
        withOpenJournal(file) { database ->
            createSchema(database)
            rejectedReadInCommittedTransaction(database, VALID_SCOPE)
            inTransaction(database) {
                PairStateJournalRows.initialize(database, VALID_SCOPE, sealed)
                expectRowsRejected { PairStateJournalRows.initialize(database, VALID_SCOPE, opaque(4)) }
                listOf(
                    ZERO_DIGEST,
                    VALID_SCOPE.uppercase(),
                    VALID_SCOPE.dropLast(1),
                    VALID_SCOPE.replace('a', 'g'),
                ).forEach { invalidScope ->
                    expectRowsRejected { PairStateJournalRows.initialize(database, invalidScope, opaque(4)) }
                    expectRowsRejected { PairStateJournalRows.readState(database, invalidScope) }
                }
                expectRowsRejected { PairStateJournalRows.initialize(database, VALID_SCOPE, ByteArray(0)) }
                expectRowsRejected {
                    PairStateJournalRows.initialize(
                        database,
                        VALID_SCOPE,
                        ByteArray(MAX_SEALED_STATE_BYTES + 1),
                    )
                }
                expectRowsRejected { PairStateJournalRows.readState(database, OTHER_SCOPE) }
                val state = PairStateJournalRows.readState(database, VALID_SCOPE)
                assertEquals(1L, state.generation)
                assertEquals(digest, state.sealedDigest)
                assertArrayEquals(sealed, state.copySealed())
            }
            assertFalse(database.inTransaction())
            expectRowsRejected { PairStateJournalRows.initialize(database, VALID_SCOPE, opaque(4)) }
            expectRowsRejected { PairStateJournalRows.readState(database, VALID_SCOPE) }
        }
    }

    @Test
    fun callerRollbackLeavesNoRowAfterReopen() {
        val file = File(root, "rollback.sqlite")
        withOpenJournal(file) { database ->
            createSchema(database)
            database.beginTransaction()
            try {
                PairStateJournalRows.initialize(database, VALID_SCOPE, opaque(5))
            } finally {
                database.endTransaction()
            }
        }
        withOpenJournal(file) { database ->
            rejectedReadInCommittedTransaction(database, VALID_SCOPE)
        }
    }

    @Test
    fun directSqlGenerationIncrementWithMismatchedDigestOrSealedRejectsWithoutRepair() {
        val file = File(root, "tampered.sqlite")
        val sealed = opaque(6)
        val sealedDigest = DeviceIdentityCrypto.sha256Hex(sealed)
        val wrongDigest = (if (sealedDigest[0] == '0') "1" else "0") + sealedDigest.drop(1)
        withOpenJournal(file) { database ->
            createSchema(database)
            initializeRow(database, VALID_SCOPE, sealed)
            inTransaction(database) {
                updateGenerationAndDigest(database, wrongDigest)
                PairStateJournalSchema.validate(database)
                expectRowsRejected { PairStateJournalRows.readState(database, VALID_SCOPE) }
            }
            assertStoredState(database, generation = 2L, sealedDigest = wrongDigest, sealed = sealed)
            val corruptSealed = sealed.copyOf().also { it[0] = (it[0].toInt() xor 0xff).toByte() }
            inTransaction(database) {
                database.compileStatement(
                    "UPDATE pair_state SET generation = generation + 1, " +
                        "sealed = ?, sealed_digest = ? WHERE id = 1",
                ).use { statement ->
                    statement.bindBlob(1, corruptSealed)
                    statement.bindString(2, sealedDigest)
                    assertEquals(1, statement.executeUpdateDelete())
                }
                PairStateJournalSchema.validate(database)
                expectRowsRejected { PairStateJournalRows.readState(database, VALID_SCOPE) }
            }
            assertStoredState(database, generation = 3L, sealedDigest = sealedDigest, sealed = corruptSealed)
        }
    }

    @Test
    fun corruptOversizedAndWrongTypeRowsRejectBoundedWithoutRepairOrPlaintext() {
        val file = File(root, "corrupt-row.sqlite")
        val sealed = opaque(7)
        val sealedDigest = DeviceIdentityCrypto.sha256Hex(sealed)
        val oversized = ByteArray(MAX_SEALED_STATE_BYTES + 1)
            .also { PLAINTEXT_SENTINEL.encodeToByteArray().copyInto(it) }
        withOpenJournal(file) { database ->
            createSchema(database)
            initializeRow(database, VALID_SCOPE, sealed)
            rewriteSealedIgnoringChecks(database, sealedDigest) { it.bindBlob(1, oversized) }
            val blobFailure = rejectedReadInCommittedTransaction(database, VALID_SCOPE)
            assertFalse(blobFailure.message.orEmpty().contains(PLAINTEXT_SENTINEL))
            assertEquals("blob" to (MAX_SEALED_STATE_BYTES + 1L), storedSealedShape(database))
            rewriteSealedIgnoringChecks(database, sealedDigest) { it.bindString(1, PLAINTEXT_SENTINEL) }
            val textFailure = rejectedReadInCommittedTransaction(database, VALID_SCOPE)
            assertFalse(textFailure.message.orEmpty().contains(PLAINTEXT_SENTINEL))
            assertEquals("text" to PLAINTEXT_SENTINEL.length.toLong(), storedSealedShape(database))
            assertEquals(0, pragmaInt(database, "PRAGMA ignore_check_constraints"))
        }
    }
}
