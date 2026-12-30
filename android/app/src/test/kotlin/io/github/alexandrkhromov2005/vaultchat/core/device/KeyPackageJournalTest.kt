package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.test.core.app.ApplicationProvider
import java.io.File
import java.io.RandomAccessFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode

@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class KeyPackageJournalTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val server = "https://vault.example"
    private val otherServer = "https://other.example"
    private val account = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val otherAccount = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val device = "33333333-3333-4333-8333-333333333333"
    private val otherDevice = "44444444-4444-4444-8444-444444444444"
    private val ref = "ab".repeat(32)
    private val ref2 = "cd".repeat(32)

    @After
    fun tearDown() {
        KeyPackageJournalStorage.directory(context).deleteRecursively()
    }

    private fun journal(
        server: String = this.server,
        account: String = this.account,
        device: String = this.device,
        checkSession: () -> Unit = {},
    ) = KeyPackageJournalStorage.open(context, server, account, device, checkSession)

    private fun refAt(index: Int): String = (index + 1).toString(16).padStart(64, '0')

    private fun wire(tag: Int = 1, size: Int = 32): ByteArray = ByteArray(size) { tag.toByte() }

    private fun sealed(tag: Int = 1, size: Int = 64, version: Int = 1): ByteArray =
        ByteArray(size) { if (it == 0) version.toByte() else tag.toByte() }

    private data class StoredRow(
        val status: String,
        val digest: String,
        val trustVersion: Long,
        val wire: ByteArray?,
        val sealed: ByteArray?,
    )

    private fun row(journal: KeyPackageJournal, keyRef: String): StoredRow? {
        val db = SQLiteDatabase.openDatabase(
            journal.databaseFile.path,
            null,
            SQLiteDatabase.OPEN_READONLY,
        )
        try {
            db.rawQuery(
                "SELECT status, digest, trust_version, wire, sealed FROM key_packages WHERE ref = ?",
                arrayOf(keyRef),
            ).use { cursor ->
                if (!cursor.moveToFirst()) return null
                assertEquals(1, cursor.count)
                return StoredRow(
                    status = cursor.getString(0),
                    digest = cursor.getString(1),
                    trustVersion = cursor.getLong(2),
                    wire = if (cursor.isNull(3)) null else cursor.getBlob(3),
                    sealed = if (cursor.isNull(4)) null else cursor.getBlob(4),
                )
            }
        } finally {
            db.close()
        }
    }

    private fun countRows(journal: KeyPackageJournal, where: String = "1 = 1"): Long {
        val db = SQLiteDatabase.openDatabase(
            journal.databaseFile.path,
            null,
            SQLiteDatabase.OPEN_READONLY,
        )
        try {
            db.rawQuery("SELECT COUNT(*) FROM key_packages WHERE $where", null).use { cursor ->
                assertTrue(cursor.moveToFirst())
                return cursor.getLong(0)
            }
        } finally {
            db.close()
        }
    }

    private suspend fun expectFailure(block: suspend () -> Unit) {
        try {
            block()
        } catch (_: KeyPackageJournalException) {
            return
        }
        fail("expected KeyPackageJournalException")
    }

    @Test
    fun persistsAcrossReopenAndAcceptsOnlyExactPendingRetry() = runBlocking {
        val first = journal()
        val wire1 = wire(1)
        val sealed1 = sealed(1)
        first.putPending(ref, wire1, sealed1, 1L)

        assertEquals(
            context.noBackupFilesDir.canonicalFile,
            first.databaseFile.parentFile.parentFile.canonicalFile,
        )
        assertEquals(KeyPackageJournalStorage.directory(context), first.databaseFile.parentFile)
        assertEquals(first.databaseFile, journal().databaseFile)
        assertEquals(
            deviceIdentityStorageId(server, account) + "-" + device,
            first.scopeId,
        )
        val stored = row(first, ref)!!
        assertEquals("pending", stored.status)
        assertEquals(DeviceIdentityCrypto.sha256Hex(wire1), stored.digest)
        assertEquals(1L, stored.trustVersion)
        assertArrayEquals(wire1, stored.wire!!)
        assertArrayEquals(sealed1, stored.sealed!!)

        val reopened = journal()
        assertArrayEquals(wire1, reopened.readPendingWire(ref, 1L))
        reopened.putPending(ref, wire1, sealed1, 1L)
        assertEquals(1L, countRows(reopened))

        expectFailure { reopened.putPending(ref, wire(2), sealed1, 1L) }
        expectFailure { reopened.putPending(ref, wire1, sealed(2), 1L) }
        expectFailure { reopened.putPending(ref, wire1, sealed1, 2L) }
        expectFailure { reopened.putPending(ref2, wire1, sealed(2), 1L) }
        reopened.putPending(ref2, wire(2), sealed(2), 1L)
        assertArrayEquals(wire(2), reopened.readPendingWire(ref2, 1L))
        assertEquals(2L, countRows(reopened))
        assertFalse(File(first.databaseFile.path + "-wal").exists())
        assertFalse(File(first.databaseFile.path + "-shm").exists())
        assertFalse(File(first.databaseFile.path + "-journal").exists())
    }

    @Test
    fun concurrentTakeHasOneWinnerClearsBothValuesAndDeniesReuse() = runBlocking {
        val journal = journal()
        val wire1 = wire(1)
        val sealed1 = sealed(1)
        journal.putPending(ref, wire1, sealed1, 1L)

        val results = List(8) {
            async(Dispatchers.Default) {
                runCatching { journal.takeForWelcome(ref, 1L) }
            }
        }.awaitAll()
        val winners = results.mapNotNull { it.getOrNull() }
        assertEquals(1, winners.size)
        assertArrayEquals(sealed1, winners.single())
        assertEquals(7, results.count { it.exceptionOrNull() is KeyPackageJournalException })

        val stored = row(journal, ref)!!
        assertEquals("consumed", stored.status)
        assertEquals(DeviceIdentityCrypto.sha256Hex(wire1), stored.digest)
        assertEquals(1L, stored.trustVersion)
        assertNull(stored.wire)
        assertNull(stored.sealed)
        assertNull(journal.readPendingWire(ref, 1L))

        val reopened = journal()
        expectFailure { reopened.takeForWelcome(ref, 1L) }
        expectFailure { reopened.putPending(ref, wire1, sealed1, 1L) }
        expectFailure { reopened.putPending(ref, wire(2), sealed(2), 1L) }
        expectFailure { reopened.putPending(ref2, wire1, sealed(2), 1L) }
    }

    @Test
    fun exactVersionScopeAndRetirementKeepOnlyTombstones() = runBlocking {
        val journal = journal()
        val wire1 = wire(1)
        val sealed1 = sealed(1)
        val wire2 = wire(2)
        val sealed2 = sealed(2)
        journal.putPending(ref, wire1, sealed1, 1L)
        journal.putPending(ref2, wire2, sealed2, 2L)

        assertNull(journal.readPendingWire(ref, 2L))
        expectFailure { journal.takeForWelcome(ref, 2L) }
        assertArrayEquals(wire1, journal.readPendingWire(ref, 1L))
        assertArrayEquals(wire2, journal.readPendingWire(ref2, 2L))

        for (other in listOf(
            journal(device = otherDevice),
            journal(account = otherAccount),
            journal(server = otherServer),
        )) {
            assertNotEquals(journal.databaseFile, other.databaseFile)
            assertNull(other.readPendingWire(ref, 1L))
            expectFailure { other.takeForWelcome(ref, 1L) }
            assertEquals(0, other.retireObsolete(3L))
        }
        val otherDeviceJournal = journal(device = otherDevice)
        otherDeviceJournal.putPending(ref, wire1, sealed1, 1L)
        assertArrayEquals(wire1, otherDeviceJournal.readPendingWire(ref, 1L))

        assertEquals(0, journal.retireObsolete(1L))
        assertEquals(1, journal.retireObsolete(2L))
        assertNull(journal.readPendingWire(ref, 1L))
        expectFailure { journal.takeForWelcome(ref, 1L) }
        expectFailure { journal.putPending(ref, wire1, sealed1, 2L) }
        val retired = row(journal, ref)!!
        assertEquals("retired", retired.status)
        assertEquals(DeviceIdentityCrypto.sha256Hex(wire1), retired.digest)
        assertEquals(1L, retired.trustVersion)
        assertNull(retired.wire)
        assertNull(retired.sealed)
        assertArrayEquals(wire2, journal.readPendingWire(ref2, 2L))
        assertEquals(1, journal.retireObsolete(3L))
        assertEquals(2L, countRows(journal))
    }

    @Test
    fun consumedLinkRequiresExactTombstoneAfterReopenWithoutReleasingPackage() = runBlocking {
        val first = journal()
        val digest = DeviceIdentityCrypto.sha256Hex(wire(1))
        val digest2 = DeviceIdentityCrypto.sha256Hex(wire(2))
        expectFailure { first.requireConsumedLink(first.scopeId, ref, digest, 1L) }
        assertFalse(first.databaseFile.exists())
        first.putPending(ref, wire(1), sealed(1), 1L)
        first.putPending(ref2, wire(2), sealed(2), 1L)
        expectFailure { first.requireConsumedLink(first.scopeId, ref, digest, 1L) }
        first.takeForWelcome(ref, 1L).fill(0)
        assertEquals(1, first.retireObsolete(2L))

        val reopened = journal()
        reopened.requireConsumedLink(first.scopeId, ref, digest, 1L)
        expectFailure { reopened.requireConsumedLink(first.scopeId, ref, digest2, 1L) }
        expectFailure { reopened.requireConsumedLink(first.scopeId, ref, digest, 2L) }
        expectFailure { reopened.requireConsumedLink(first.scopeId, ref, digest, 0L) }
        expectFailure { reopened.requireConsumedLink(first.scopeId, ref2, digest2, 1L) }
        expectFailure { reopened.requireConsumedLink(first.scopeId, ref, "G".repeat(64), 1L) }
        expectFailure { reopened.requireConsumedLink(first.scopeId, ref.uppercase(), digest, 1L) }
        for (other in listOf(
            journal(server = otherServer),
            journal(account = otherAccount),
            journal(device = otherDevice),
        )) {
            other.putPending(ref, wire(1), sealed(1), 1L)
            other.takeForWelcome(ref, 1L).fill(0)
            expectFailure { other.requireConsumedLink(first.scopeId, ref, digest, 1L) }
        }
        var sessionChecks = 0
        val invalidated = journal(checkSession = { if (++sessionChecks > 1) error("session changed") })
        expectFailure { invalidated.requireConsumedLink(first.scopeId, ref, digest, 1L) }
        expectFailure { reopened.takeForWelcome(ref, 1L) }
        assertEquals("consumed", row(reopened, ref)!!.status)
        assertNull(row(reopened, ref)!!.wire)
        assertNull(row(reopened, ref)!!.sealed)
        assertEquals(2L, countRows(reopened))
    }

    private fun claim(
        journal: KeyPackageJournal,
        keyRef: String = ref,
        tag: Int = 1,
        pairScope: String = "ef".repeat(32),
        version: Long = 1L,
    ) = KeyPackageJournal.PairClaim(
        journal.scopeId, keyRef, DeviceIdentityCrypto.sha256Hex(wire(tag)), version, pairScope,
    )

    @Test
    fun freshClaimConsumesOnceAndNeverReleasesLegacyConsumedOrWrongScope() = runBlocking {
        val first = journal()
        val fresh = claim(first)
        first.putPending(ref, wire(1), sealed(1), 1L)
        first.putPending(ref2, wire(2), sealed(2), 1L)
        expectFailure { first.requirePairClaim(fresh) }
        expectFailure { first.withFreshPairClaim(fresh.copy(scopeId = journal(device = otherDevice).scopeId)) { _, _ -> fail("unexpected fresh claim") } }
        expectFailure { first.withFreshPairClaim(fresh.copy(wireDigest = DeviceIdentityCrypto.sha256Hex(wire(2)))) { _, _ -> fail("unexpected fresh claim") } }
        expectFailure { first.withFreshPairClaim(fresh.copy(trustVersion = 2L)) { _, _ -> fail("unexpected fresh claim") } }
        assertEquals("pending", row(first, ref)!!.status)
        var borrowed: ByteArray? = null
        first.withFreshPairClaim(fresh) { actual, bytes ->
            // Callback is outside device lock and sees the committed claim, not a pending row.
            journal().requirePairClaim(actual)
            assertEquals(fresh, actual)
            assertArrayEquals(sealed(1), bytes)
            borrowed = bytes
        }
        assertTrue(borrowed!!.all { it == 0.toByte() })
        assertEquals("consumed", row(first, ref)!!.status)
        assertNull(row(first, ref)!!.wire)
        assertNull(row(first, ref)!!.sealed)
        first.takeForWelcome(ref2, 1L).fill(0)
        val reopened = journal()
        reopened.requirePairClaim(fresh)
        expectFailure { reopened.withFreshPairClaim(fresh) { _, _ -> fail("unexpected fresh claim") } }
        expectFailure { reopened.withFreshPairClaim(fresh.copy(pairScopeDigest = "fa".repeat(32))) { _, _ -> fail("unexpected fresh claim") } }
        val legacy = claim(first, ref2, 2, "fa".repeat(32))
        expectFailure { reopened.withFreshPairClaim(legacy) { _, _ -> fail("unexpected fresh claim") } }
        expectFailure { reopened.requirePairClaim(legacy) }
        expectFailure { reopened.requirePairClaim(fresh.copy(pairScopeDigest = "fa".repeat(32))) }
        expectFailure { reopened.requirePairClaim(fresh.copy(trustVersion = 2L)) }
    }

    @Test
    fun competingPairClaimsRollBackLosingConsumeAndNeverReuseRef() = runBlocking {
        val first = journal()
        first.putPending(ref, wire(1), sealed(1), 1L)
        first.putPending(ref2, wire(2), sealed(2), 1L)
        val candidates = listOf(claim(first), claim(first, ref2, 2))
        val results = candidates.map { candidate ->
            async(Dispatchers.Default) {
                runCatching { journal().withFreshPairClaim(candidate) { _, _ -> candidate } }
            }
        }.awaitAll()
        val winner = results.single { it.isSuccess }.getOrThrow()
        val loser = candidates.single { it != winner }
        val reopened = journal()
        reopened.requirePairClaim(winner)
        assertEquals("consumed", row(first, winner.ref)!!.status)
        assertEquals("pending", row(first, loser.ref)!!.status)
        expectFailure { reopened.requirePairClaim(loser) }
        expectFailure { reopened.withFreshPairClaim(winner.copy(pairScopeDigest = "f1".repeat(32))) { _, _ -> fail("unexpected fresh claim") } }
        val second = loser.copy(pairScopeDigest = "f1".repeat(32))
        reopened.withFreshPairClaim(second) { _, _ -> Unit }
        reopened.requirePairClaim(second)
    }

    @Test
    fun claimSessionFailureBeforeCommitRollsBackAndAfterCommitBurnsAttempt() = runBlocking {
        val first = journal()
        first.putPending(ref, wire(1), sealed(1), 1L)
        val claim = claim(first)
        var calls = 0
        var failAt = 2
        val guarded = journal(checkSession = { if (++calls == failAt) error("session changed") })
        expectFailure { guarded.withFreshPairClaim(claim) { _, _ -> fail("unexpected fresh claim") } }
        assertEquals("pending", row(first, ref)!!.status)
        expectFailure { first.requirePairClaim(claim) }
        calls = 0
        failAt = 3
        expectFailure { guarded.withFreshPairClaim(claim) { _, _ -> fail("unexpected fresh claim") } }
        val reopened = journal()
        reopened.requirePairClaim(claim)
        assertEquals("consumed", row(first, ref)!!.status)
        expectFailure { reopened.withFreshPairClaim(claim) { _, _ -> fail("unexpected fresh claim") } }
    }

    @Test
    fun callbackFailureBurnsClaimAndClaimRowsCannotBeReplaced() = runBlocking {
        val first = journal()
        first.putPending(ref, wire(1), sealed(1), 1L)
        val fresh = claim(first)
        var borrowed: ByteArray? = null
        val result = runCatching {
            first.withFreshPairClaim(fresh) { _, bytes ->
                borrowed = bytes
                error("simulated native join failure")
            }
        }
        assertTrue(result.isFailure)
        assertTrue(borrowed!!.all { it == 0.toByte() })
        journal().requirePairClaim(fresh)
        expectFailure { journal().withFreshPairClaim(fresh) { _, _ -> fail("unexpected fresh claim") } }
        SQLiteDatabase.openDatabase(first.databaseFile.path, null, SQLiteDatabase.OPEN_READWRITE).use { database ->
            database.execSQL("PRAGMA recursive_triggers = ON")
            assertTrue(runCatching { database.execSQL("DELETE FROM joined_pair_claims") }.isFailure)
            assertTrue(runCatching { database.execSQL("UPDATE joined_pair_claims SET ref=ref") }.isFailure)
            assertTrue(runCatching {
                database.execSQL(
                    "INSERT OR REPLACE INTO joined_pair_claims VALUES (?, ?, ?, ?)",
                    arrayOf<Any>(fresh.ref, fresh.pairScopeDigest, fresh.wireDigest, fresh.trustVersion),
                )
            }.isFailure)
            database.execSQL("DROP TRIGGER joined_pair_claims_no_update")
            database.execSQL(
                "CREATE TRIGGER joined_pair_claims_no_update BEFORE UPDATE ON joined_pair_claims BEGIN SELECT 1; END",
            )
        }
        expectFailure { journal().requirePairClaim(fresh) }
    }

    @Test
    fun v1MigrationKeepsTombstonesAndRollsBackOnSessionFailure() = runBlocking {
        val first = journal()
        first.putPending(ref, wire(1), sealed(1), 1L)
        first.takeForWelcome(ref, 1L).fill(0)
        first.putPending(ref2, wire(2), sealed(2), 1L)
        // Construct the exact previously deployed-schema shape, with existing rows intact.
        SQLiteDatabase.openDatabase(first.databaseFile.path, null, SQLiteDatabase.OPEN_READWRITE).use { database ->
            database.execSQL("DROP TABLE joined_pair_claims")
            database.execSQL("DROP TABLE journal_meta")
            database.execSQL(
                "CREATE TABLE journal_meta (id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1), " +
                    "scope TEXT NOT NULL, schema_version INTEGER NOT NULL CHECK(schema_version = 1))",
            )
            database.execSQL("INSERT INTO journal_meta VALUES (1, ?, 1)", arrayOf(first.scopeId))
            database.execSQL("PRAGMA user_version = 1")
        }
        var checks = 0
        val interrupted = journal(checkSession = { if (++checks == 2) error("migration interrupted") })
        expectFailure { interrupted.readPendingWire(ref2, 1L) }
        SQLiteDatabase.openDatabase(first.databaseFile.path, null, SQLiteDatabase.OPEN_READONLY).use { database ->
            database.rawQuery("PRAGMA user_version", null).use { cursor ->
                assertTrue(cursor.moveToFirst())
                assertEquals(1, cursor.getInt(0))
            }
            database.rawQuery("SELECT 1 FROM sqlite_master WHERE name='joined_pair_claims'", null).use { cursor ->
                assertFalse(cursor.moveToFirst())
            }
        }
        val reopened = journal()
        assertArrayEquals(wire(2), reopened.readPendingWire(ref2, 1L))
        assertEquals("consumed", row(first, ref)!!.status)
        expectFailure { reopened.withFreshPairClaim(claim(first)) { _, _ -> fail("unexpected fresh claim") } }
        val fresh = claim(first, ref2, 2)
        reopened.withFreshPairClaim(fresh) { _, _ -> Unit }
        reopened.requirePairClaim(fresh)
        SQLiteDatabase.openDatabase(first.databaseFile.path, null, SQLiteDatabase.OPEN_READONLY).use { database ->
            database.rawQuery("PRAGMA user_version", null).use { cursor ->
                assertTrue(cursor.moveToFirst())
                assertEquals(2, cursor.getInt(0))
            }
        }
    }

    @Test
    fun capAndInputValidationRejectWithoutEviction() = runBlocking {
        val journal = journal()
        for (i in 0 until 16) {
            journal.putPending(refAt(i), wire(i + 1), sealed(i + 1), if (i < 8) 1L else 2L)
        }
        expectFailure { journal.putPending(refAt(16), wire(17), sealed(17), 2L) }
        assertArrayEquals(wire(1), journal.readPendingWire(refAt(0), 1L))
        assertEquals(16L, countRows(journal, "status = 'pending'"))
        journal.putPending(refAt(0), wire(1), sealed(1), 1L)
        assertEquals(0, journal.retireObsolete(1L))
        assertEquals(8, journal.retireObsolete(2L))
        assertEquals(8L, countRows(journal, "status = 'pending'"))
        journal.putPending(refAt(16), wire(17), sealed(17), 2L)
        assertEquals(9L, countRows(journal, "status = 'pending'"))
        assertEquals(17L, countRows(journal))

        for (bad in listOf(
            ref.uppercase(),
            ref.dropLast(1),
            "g" + ref.drop(1),
            "0".repeat(64),
        )) {
            expectFailure { journal.putPending(bad, wire(20), sealed(20), 1L) }
        }
        expectFailure { journal.putPending(refAt(20), wire(20), sealed(20), 0L) }
        expectFailure { journal.putPending(refAt(20), wire(20), sealed(20), -1L) }
        expectFailure { journal.putPending(refAt(20), ByteArray(0), sealed(20), 1L) }
        expectFailure { journal.putPending(refAt(20), ByteArray(16 * 1024 + 1), sealed(20), 1L) }
        expectFailure { journal.putPending(refAt(20), wire(20), sealed(20, size = 29), 1L) }
        expectFailure {
            journal.putPending(refAt(20), wire(20), sealed(20, size = 64 * 1024 + 1), 1L)
        }
        expectFailure { journal.putPending(refAt(20), wire(20), sealed(20, version = 2), 1L) }

        journal.putPending(refAt(30), ByteArray(1) { 0x31 }, sealed(30, size = 30), 1L)
        journal.putPending(refAt(31), wire(31, 16 * 1024), sealed(31, size = 64 * 1024), 1L)
        assertArrayEquals(ByteArray(1) { 0x31 }, journal.readPendingWire(refAt(30), 1L))
        assertArrayEquals(wire(31, 16 * 1024), journal.readPendingWire(refAt(31), 1L))
    }

    @Test
    fun checkSessionAbortsBeforeCommitAndRollsBackMutations() = runBlocking {
        var calls = 0
        var failAt = -1
        val guarded = journal(checkSession = {
            calls++
            if (calls == failAt) throw IllegalStateException("session ended")
        })
        val normal = journal()
        guarded.putPending(ref, wire(1), sealed(1), 1L)
        assertEquals(2, calls)

        failAt = calls + 2
        expectFailure { guarded.putPending(ref2, wire(2), sealed(2), 1L) }
        assertNull(normal.readPendingWire(ref2, 1L))
        assertArrayEquals(wire(1), normal.readPendingWire(ref, 1L))

        normal.putPending(ref2, wire(2), sealed(2), 1L)
        failAt = calls + 2
        expectFailure { guarded.takeForWelcome(ref2, 1L) }
        failAt = -1
        assertEquals("pending", row(normal, ref2)!!.status)
        assertArrayEquals(wire(2), normal.readPendingWire(ref2, 1L))

        failAt = calls + 2
        expectFailure { guarded.retireObsolete(2L) }
        failAt = -1
        assertEquals("pending", row(normal, ref2)!!.status)
        assertArrayEquals(sealed(2), normal.takeForWelcome(ref2, 1L))
    }

    @Test
    fun foreignCorruptAndUnknownSchemasFailClosedWithoutReset() = runBlocking {
        val journal = journal()
        journal.putPending(ref, wire(1), sealed(1), 1L)

        val foreign = journal(device = otherDevice)
        journal.databaseFile.copyTo(foreign.databaseFile, overwrite = true)
        val copied = foreign.databaseFile.readBytes()
        expectFailure { foreign.readPendingWire(ref, 1L) }
        expectFailure { foreign.putPending(ref2, wire(2), sealed(2), 1L) }
        assertArrayEquals(copied, foreign.databaseFile.readBytes())

        val db = SQLiteDatabase.openDatabase(
            journal.databaseFile.path,
            null,
            SQLiteDatabase.OPEN_READWRITE,
        )
        try {
            db.execSQL("PRAGMA user_version = 3")
        } finally {
            db.close()
        }
        expectFailure { journal.readPendingWire(ref, 1L) }
        expectFailure { journal.putPending(ref2, wire(2), sealed(2), 1L) }
        assertArrayEquals(wire(1), row(journal, ref)!!.wire!!)

        val corrupt = journal(device = otherDevice)
        corrupt.databaseFile.writeBytes(ByteArray(64) { 0x7f })
        val garbage = corrupt.databaseFile.readBytes()
        repeat(3) {
            expectFailure { corrupt.readPendingWire(ref, 1L) }
            expectFailure { corrupt.takeForWelcome(ref, 1L) }
            expectFailure { corrupt.putPending(ref2, wire(2), sealed(2), 1L) }
            expectFailure { corrupt.retireObsolete(2L) }
            assertTrue(corrupt.databaseFile.isFile)
            assertArrayEquals(garbage, corrupt.databaseFile.readBytes())
        }
    }

    @Test
    fun wrongWireDigestFailsWithoutReleasingOrMutatingRow() = runBlocking {
        val journal = journal()
        journal.putPending(ref, wire(1), sealed(1), 1L)
        val wrongDigest = DeviceIdentityCrypto.sha256Hex(wire(3))
        val db = SQLiteDatabase.openDatabase(
            journal.databaseFile.path,
            null,
            SQLiteDatabase.OPEN_READWRITE,
        )
        try {
            db.execSQL(
                "INSERT INTO key_packages (ref, digest, trust_version, wire, sealed, status) " +
                    "VALUES (?, ?, ?, ?, ?, 'pending')",
                arrayOf<Any>(ref2, wrongDigest, 1L, wire(2), sealed(1)),
            )
        } finally {
            db.close()
        }

        expectFailure { journal.readPendingWire(ref2, 1L) }
        expectFailure { journal.takeForWelcome(ref2, 1L) }
        val stored = row(journal, ref2)!!
        assertEquals("pending", stored.status)
        assertEquals(wrongDigest, stored.digest)
        assertEquals(1L, stored.trustVersion)
        assertArrayEquals(wire(2), stored.wire)
        assertArrayEquals(sealed(1), stored.sealed)
        assertArrayEquals(wire(1), journal.readPendingWire(ref, 1L))
    }

    @Test
    fun sessionAbortBeforeReadReturnOrCommittedReleaseNeverReturnsRecord() = runBlocking {
        var calls = 0
        var failAt = -1
        val guarded = journal(checkSession = {
            calls++
            if (calls == failAt) throw IllegalStateException("session ended")
        })
        val normal = journal()
        guarded.putPending(ref, wire(1), sealed(1), 1L)

        failAt = calls + 2
        expectFailure { guarded.readPendingWire(ref, 1L) }
        failAt = -1
        assertArrayEquals(wire(1), normal.readPendingWire(ref, 1L))
        assertEquals("pending", row(normal, ref)!!.status)

        failAt = calls + 3
        expectFailure { guarded.takeForWelcome(ref, 1L) }
        failAt = -1
        val consumed = row(normal, ref)!!
        assertEquals("consumed", consumed.status)
        assertEquals(DeviceIdentityCrypto.sha256Hex(wire(1)), consumed.digest)
        assertEquals(1L, consumed.trustVersion)
        assertNull(consumed.wire)
        assertNull(consumed.sealed)
        assertNull(normal.readPendingWire(ref, 1L))
        expectFailure { normal.takeForWelcome(ref, 1L) }
    }

    @Test
    fun missingDatabaseWithRollbackJournalFailsClosedWithoutCreatingDatabase() = runBlocking {
        val journal = journal(device = otherDevice)
        val dir = KeyPackageJournalStorage.directory(context)
        assertTrue(dir.isDirectory || dir.mkdirs())
        val rollback = File(journal.databaseFile.path + "-journal")
        rollback.writeBytes(byteArrayOf(1, 2, 3))
        val original = rollback.readBytes()

        expectFailure { journal.putPending(ref, wire(1), sealed(1), 1L) }
        expectFailure { journal.readPendingWire(ref, 1L) }
        expectFailure { journal.takeForWelcome(ref, 1L) }
        assertFalse(journal.databaseFile.exists())
        assertArrayEquals(original, rollback.readBytes())
    }

    @Test
    fun busyFileLockFailsClosedAndReleasesAfterward() = runBlocking {
        val journal = journal()
        journal.putPending(ref, wire(1), sealed(1), 1L)

        RandomAccessFile(journal.lockFile, "rw").use { holder ->
            val lock = holder.channel.lock()
            try {
                expectFailure { journal.readPendingWire(ref, 1L) }
                expectFailure { journal.takeForWelcome(ref, 1L) }
                expectFailure { journal.putPending(ref2, wire(2), sealed(2), 1L) }
            } finally {
                lock.release()
            }
        }
        assertArrayEquals(wire(1), journal.readPendingWire(ref, 1L))
    }
}
