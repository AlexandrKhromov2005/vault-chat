package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.test.core.app.ApplicationProvider
import java.io.File
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode

/** Synthetic SQLite only: ACK metadata is not authenticated here, no MLS/network release. */
@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairStateJoinPendingTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val root = File(context.noBackupFilesDir, "pair-join-test-${System.nanoTime()}")
    private val file = File(root, "pair.sqlite")
    private val pairScope = "12".repeat(32)
    private val claim = KeyPackageJournal.PairClaim("synthetic-device-scope", "34".repeat(32), "56".repeat(32), 7L, pairScope)
    private val opaque = ByteArray(64) { 0x61 }

    @After
    fun tearDown() { root.deleteRecursively() }

    private fun open(): SQLiteDatabase {
        check(root.isDirectory || root.mkdirs())
        val database = SQLiteDatabase.openOrCreateDatabase(file, null)
        database.execSQL("PRAGMA foreign_keys = ON")
        database.execSQL("PRAGMA recursive_triggers = ON")
        database.execSQL("PRAGMA writable_schema = OFF")
        database.execSQL("PRAGMA ignore_check_constraints = OFF")
        return database
    }

    private fun <T> tx(db: SQLiteDatabase, commit: Boolean = true, block: () -> T): T {
        db.beginTransaction()
        try {
            val result = block()
            if (commit) db.setTransactionSuccessful()
            return result
        } finally {
            db.endTransaction()
        }
    }

    private fun install(db: SQLiteDatabase) = PairStateJournalRows.initializeJoined(
        db, pairScope, claim, claim.ref, 1uL, ULong.MAX_VALUE, opaque,
    )

    private fun assertRejected(block: () -> Unit) {
        val failure = runCatching(block).exceptionOrNull()
        assertTrue(failure is PairStateJournalRowsException || failure is PairStateJournalSchemaException)
    }

    @Test
    fun singleRowRollbackAndReopenPreserveExactClaimBoundPendingAck() {
        assertEquals("bbce5dc88e5ad287f0e2bf5ce48f00d99970306a14b4421dde9992b5a0e0f3d2", PairStateJournalRows.nativeJoinScopeDigest(claim))
        open().use { db ->
            tx(db) { PairStateJournalSchema.createJoinPending(db) }
            tx(db, commit = false) { install(db) }
            tx(db) { assertRejected { PairStateJournalRows.readJoinedPending(db, pairScope, claim) } }
            tx(db) { install(db) }
        }
        repeat(2) {
            open().use { db ->
                tx(db) {
                    val pending = PairStateJournalRows.readJoinedPending(db, pairScope, claim)
                    assertEquals(1L, pending.state.generation)
                    assertEquals(ULong.MAX_VALUE, pending.epoch)
                    assertEquals("bbce5dc88e5ad287f0e2bf5ce48f00d99970306a14b4421dde9992b5a0e0f3d2", pending.nativeScopeDigest)
                    assertEquals("527a31b04e3fac0a95e790656b34f50b979d8a231225813c0a719c5210d5efc6", pending.acknowledgementId)
                    assertArrayEquals(opaque, pending.state.copySealed())
                    for (wrong in listOf(
                        claim.copy(ref = "78".repeat(32)),
                        claim.copy(wireDigest = "9a".repeat(32)),
                        claim.copy(trustVersion = 8L),
                        claim.copy(pairScopeDigest = "bc".repeat(32)),
                    )) {
                        assertRejected { PairStateJournalRows.readJoinedPending(db, pairScope, wrong) }
                    }
                    assertRejected { install(db) }
                    assertRejected { PairStateJournalRows.readState(db, pairScope) }
                }
            }
        }
    }

    @Test
    fun missingMarkerAndWrongCandidateFailAndPendingBlocksAllRatchetMutation() {
        open().use { db ->
            tx(db) { PairStateJournalSchema.createJoinPending(db) }
            tx(db) {
                assertRejected {
                    PairStateJournalRows.initializeJoined(db, pairScope, claim, "78".repeat(32), 1uL, 1uL, opaque)
                }
                assertRejected {
                    PairStateJournalRows.initializeJoined(db, pairScope, claim, claim.ref, 2uL, 1uL, opaque)
                }
                assertTrue(runCatching {
                    db.execSQL("INSERT INTO pair_state (id, scope_digest, generation, sealed_digest, sealed) VALUES (1, ?, 1, ?, ?)",
                        arrayOf<Any>(pairScope, DeviceIdentityCrypto.sha256Hex(opaque), opaque))
                }.isFailure)
                install(db)
                for (sql in listOf(
                    "UPDATE pair_state SET generation=2",
                    "UPDATE pair_state SET phase='active'",
                    "DELETE FROM pair_state",
                    "INSERT OR REPLACE INTO pair_state SELECT * FROM pair_state",
                    "INSERT INTO outbox SELECT 1, '00000000-0000-4000-8000-000000000001', generation, sealed_digest, sealed_digest, sealed FROM pair_state",
                    "INSERT INTO inbox SELECT 1, '00000000-0000-4000-8000-000000000001', generation, sealed_digest, sealed_digest, sealed FROM pair_state",
                )) assertTrue(runCatching { db.execSQL(sql) }.isFailure)
                assertEquals(1L, PairStateJournalRows.readJoinedPending(db, pairScope, claim).state.generation)
            }
        }
    }

    @Test
    fun onlyEmptyExactV1MigratesAndRollbackRetainsV1() {
        open().use { db ->
            tx(db) { PairStateJournalSchema.create(db) }
            tx(db, commit = false) { PairStateJournalSchema.migrateEmptyToJoinPending(db) }
            tx(db) { PairStateJournalSchema.validate(db) }
            tx(db) { PairStateJournalSchema.migrateEmptyToJoinPending(db) }
            tx(db) {
                PairStateJournalSchema.validateJoinPending(db)
                assertRejected { PairStateJournalSchema.validate(db) }
                install(db)
            }
        }
    }

    @Test
    fun populatedV1CannotInventClaimOrAckDuringMigration() {
        open().use { db ->
            tx(db) {
                PairStateJournalSchema.create(db)
                PairStateJournalRows.initialize(db, pairScope, opaque)
            }
            tx(db) {
                assertRejected { PairStateJournalSchema.migrateEmptyToJoinPending(db) }
                PairStateJournalSchema.validate(db)
                assertArrayEquals(opaque, PairStateJournalRows.readState(db, pairScope).copySealed())
            }
        }
    }
}
