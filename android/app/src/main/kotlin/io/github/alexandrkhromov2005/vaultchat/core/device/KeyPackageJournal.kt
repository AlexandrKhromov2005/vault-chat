package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import android.database.Cursor
import android.database.DatabaseErrorHandler
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteDatabaseCorruptException
import java.io.File
import java.io.RandomAccessFile
import java.nio.channels.OverlappingFileLockException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Generic rejection without row contents, wire, sealed record or scope details. */
internal class KeyPackageJournalException : Exception("key package journal unavailable")

internal object KeyPackageJournalStorage {
    private const val DIRECTORY_NAME = "key-package-journal"

    fun directory(context: Context): File = File(context.noBackupFilesDir, DIRECTORY_NAME)

    internal fun scopeId(server: String, account: String, deviceId: String): String {
        val canonicalServer = DeviceIdentityCrypto.requireCanonicalServer(server)
        val canonicalAccount = DeviceIdentityCrypto.requireCanonicalUuid(account, "account ID")
        val canonicalDevice = DeviceIdentityCrypto.requireCanonicalUuid(deviceId, "device ID")
        return deviceIdentityStorageId(canonicalServer, canonicalAccount) + "-" + canonicalDevice
    }

    fun open(
        context: Context,
        server: String,
        account: String,
        deviceId: String,
        checkSession: () -> Unit = {},
        io: CoroutineDispatcher = Dispatchers.IO,
    ): KeyPackageJournal = KeyPackageJournal(
        root = directory(context),
        scopeId = scopeId(server, account, deviceId),
        checkSession = checkSession,
        io = io,
    )
}

/**
 * Durable local journal of sealed ordinary KeyPackage records for one
 * canonical server/account/device. The SQLite file lives in its own
 * no-backup directory and stores only public wire and opaque ciphertext;
 * no private plaintext or wrapping key is ever written here. Restore remains
 * the native codec's responsibility, and this journal is not rollback
 * resistant against a privileged filesystem owner.
 */
internal class KeyPackageJournal internal constructor(
    private val root: File,
    internal val scopeId: String,
    private val checkSession: () -> Unit,
    private val io: CoroutineDispatcher,
) {
    internal val databaseFile: File = File(root, "key-packages-v1-$scopeId.sqlite")
    internal val lockFile: File = File(root, ".${databaseFile.name}.lock")

    private val stripe: Mutex
        get() = PROCESS_LOCKS[
            Math.floorMod(databaseFile.absoluteFile.normalize().path.hashCode(), PROCESS_LOCKS.size),
        ]

    /** Commits one pending row before the caller can publish it. */
    suspend fun putPending(ref: String, wire: ByteArray, sealed: ByteArray, trustVersion: Long) = locked {
        requireRef(ref)
        requireVersion(trustVersion)
        if (wire.size !in 1..MAX_WIRE_BYTES || sealed.size !in MIN_SEALED_BYTES..MAX_SEALED_BYTES) fail()
        val wireCopy = wire.copyOf()
        val sealedCopy = sealed.copyOf()
        try {
            requireWire(wireCopy)
            requireSealed(sealedCopy)
            val digest = DeviceIdentityCrypto.sha256Hex(wireCopy)
            val db = openDatabase(create = true) ?: fail()
            db.useDatabase { database ->
                inTransaction(database) {
                    val existing = findExisting(database, ref, digest)
                    if (existing != null) {
                        try {
                            if (existing.ref != ref || existing.digest != digest ||
                                existing.trustVersion != trustVersion || existing.status != PENDING ||
                                existing.wire == null || existing.sealed == null ||
                                !existing.wire.contentEquals(wireCopy) ||
                                !existing.sealed.contentEquals(sealedCopy)
                            ) {
                                fail()
                            }
                            return@inTransaction
                        } finally {
                            existing.wire?.fill(0)
                            existing.sealed?.fill(0)
                        }
                    }
                    if (countPending(database) >= MAX_PENDING) fail()
                    database.compileStatement(
                        "INSERT INTO key_packages (ref, digest, trust_version, wire, sealed, status) " +
                            "VALUES (?, ?, ?, ?, ?, 'pending')",
                    ).use { statement ->
                        statement.bindString(1, ref)
                        statement.bindString(2, digest)
                        statement.bindLong(3, trustVersion)
                        statement.bindBlob(4, wireCopy)
                        statement.bindBlob(5, sealedCopy)
                        if (statement.executeInsert() == -1L) fail()
                    }
                }
            }
        } finally {
            wireCopy.fill(0)
            sealedCopy.fill(0)
        }
    }

    /** Returns a copy of the pending public wire only for the exact trusted version. */
    suspend fun readPendingWire(ref: String, currentTrustedVersion: Long): ByteArray? = locked {
        requireRef(ref)
        requireVersion(currentTrustedVersion)
        val db = openDatabase(create = false)
        if (db == null) {
            checkSession()
            return@locked null
        }
        val row = db.useDatabase { database ->
            var first: Row? = null
            database.rawQuery(
                "SELECT $ROW_COLUMNS FROM key_packages WHERE ref = ? LIMIT 2",
                arrayOf(ref),
            ).use { cursor ->
                if (cursor.moveToFirst()) first = cursor.toRow()
                if (cursor.moveToNext()) {
                    val selected = first
                    selected?.wire?.fill(0)
                    selected?.sealed?.fill(0)
                    fail()
                }
            }
            first
        }
        if (row == null) {
            checkSession()
            return@locked null
        }
        if (row.ref != ref) {
            row.wire?.fill(0)
            row.sealed?.fill(0)
            fail()
        }
        if (row.status != PENDING) {
            row.wire?.fill(0)
            row.sealed?.fill(0)
            checkSession()
            return@locked null
        }
        val wire = row.wire ?: run {
            row.sealed?.fill(0)
            fail()
        }
        if (DeviceIdentityCrypto.sha256Hex(wire) != row.digest) {
            wire.fill(0)
            row.sealed?.fill(0)
            fail()
        }
        if (row.trustVersion != currentTrustedVersion) {
            wire.fill(0)
            row.sealed?.fill(0)
            checkSession()
            return@locked null
        }
        row.sealed?.fill(0)
        try {
            checkSession()
        } catch (e: Exception) {
            wire.fill(0)
            throw e
        }
        wire
    }

    /**
     * Atomically consumes a pending row, clears its wire and sealed bytes,
     * and returns a copy of the sealed record only after the transaction has
     * committed. A failure or uncertain commit never returns the record.
     */
    suspend fun takeForWelcome(ref: String, currentTrustedVersion: Long): ByteArray = locked {
        requireRef(ref)
        requireVersion(currentTrustedVersion)
        val db = openDatabase(create = false) ?: fail()
        var pendingOutput: ByteArray? = null
        val sealedCopy = try {
            db.useDatabase { database ->
                inTransaction(database) {
                    val row = findRow(database, ref) ?: fail()
                    try {
                        if (row.status != PENDING || row.trustVersion != currentTrustedVersion) fail()
                        val wire = row.wire ?: fail()
                        val sealed = row.sealed ?: fail()
                        if (DeviceIdentityCrypto.sha256Hex(wire) != row.digest) fail()
                        val copy = sealed.copyOf()
                        pendingOutput = copy
                        val updated = database.compileStatement(
                            "UPDATE key_packages SET status = 'consumed', wire = NULL, sealed = NULL " +
                                "WHERE ref = ? AND status = 'pending' AND trust_version = ?",
                        ).use { statement ->
                            statement.bindString(1, ref)
                            statement.bindLong(2, currentTrustedVersion)
                            statement.executeUpdateDelete()
                        }
                        if (updated != 1) fail()
                        copy
                    } finally {
                        row.wire?.fill(0)
                        row.sealed?.fill(0)
                    }
                }
            }
        } catch (e: Exception) {
            pendingOutput?.fill(0)
            throw e
        }
        try {
            checkSession()
        } catch (e: Exception) {
            sealedCopy.fill(0)
            throw e
        }
        sealedCopy
    }

    /** Immutable non-secret device-wide claim metadata, not an install capability. */
    internal data class PairClaim(
        val scopeId: String,
        val ref: String,
        val wireDigest: String,
        val trustVersion: Long,
        val pairScopeDigest: String,
    )

    /**
     * Atomically consumes and claims a pending package for exactly one pair.
     * Runs [use] once, only after commit and session validation and outside
     * the device journal lock. The sealed package is temporary and wiped even
     * on cancellation; [use] must never retain or return it. No API claims a
     * previously consumed package. A committed claim is permanent even when
     * the callback fails or the commit result is uncertain; recovery can read
     * metadata only and must never retry Welcome processing for the claim.
     */
    internal suspend fun <T> withFreshPairClaim(
        claim: PairClaim,
        use: suspend (PairClaim, ByteArray) -> T,
    ): T {
        var temporary: ByteArray? = null
        try {
            val sealed = locked {
                validateClaim(claim)
                val db = openDatabase(create = false) ?: fail()
                db.useDatabase { database ->
                    inTransaction(database) {
                        val row = findRow(database, claim.ref) ?: fail()
                        try {
                            if (row.status != PENDING || row.trustVersion != claim.trustVersion ||
                                row.digest != claim.wireDigest
                            ) fail()
                            val wire = row.wire ?: fail()
                            val record = row.sealed ?: fail()
                            if (DeviceIdentityCrypto.sha256Hex(wire) != claim.wireDigest) fail()
                            val copy = record.copyOf()
                            temporary = copy
                            database.compileStatement(
                                "UPDATE key_packages SET status = 'consumed', wire = NULL, sealed = NULL " +
                                    "WHERE ref = ? AND status = 'pending' AND trust_version = ? AND digest = ?",
                            ).use { statement ->
                                statement.bindString(1, claim.ref)
                                statement.bindLong(2, claim.trustVersion)
                                statement.bindString(3, claim.wireDigest)
                                if (statement.executeUpdateDelete() != 1) fail()
                            }
                            // Unique ref and pair scope plus trigger/cap; any refusal rolls back consume.
                            database.compileStatement(
                                "INSERT INTO joined_pair_claims (ref, pair_scope_digest, wire_digest, trust_version) " +
                                    "VALUES (?, ?, ?, ?)",
                            ).use { statement ->
                                statement.bindString(1, claim.ref)
                                statement.bindString(2, claim.pairScopeDigest)
                                statement.bindString(3, claim.wireDigest)
                                statement.bindLong(4, claim.trustVersion)
                                if (statement.executeInsert() == -1L) fail()
                            }
                            copy
                        } finally {
                            row.wire?.fill(0)
                            row.sealed?.fill(0)
                        }
                    }
                }
                checkSession()
                temporary ?: fail()
            }
            currentCoroutineContext().ensureActive()
            checkClaimSession()
            val result = use(claim, sealed)
            currentCoroutineContext().ensureActive()
            checkClaimSession()
            return result
        } finally {
            temporary?.fill(0)
        }
    }

    /** Recovery verifies exact immutable claim plus consumed tombstone; releases no package. */
    internal suspend fun requirePairClaim(claim: PairClaim) = locked {
        validateClaim(claim)
        val db = openDatabase(create = false) ?: fail()
        db.useDatabase { database ->
            database.rawQuery(
                "SELECT 1 FROM joined_pair_claims c JOIN key_packages k ON c.ref = k.ref " +
                    "WHERE c.ref = ? AND c.pair_scope_digest = ? AND c.wire_digest = ? " +
                    "AND c.trust_version = ? AND k.digest = c.wire_digest AND k.trust_version = c.trust_version " +
                    "AND k.status = 'consumed' AND k.wire IS NULL AND k.sealed IS NULL LIMIT 2",
                arrayOf(claim.ref, claim.pairScopeDigest, claim.wireDigest, claim.trustVersion.toString()),
            ).use { cursor ->
                if (!cursor.moveToFirst() || cursor.moveToNext()) fail()
            }
        }
        checkSession()
    }

    /** Reopen immutable claim metadata by protected pair identity, never from a pair DB row. */
    internal suspend fun readPairClaim(expectedScopeId: String, expectedPairScopeDigest: String): PairClaim = locked {
        if (scopeId != expectedScopeId) fail()
        requireRef(expectedPairScopeDigest)
        // A v1 DB has no claims: do not migrate/create it in a readback path.
        val db = openDatabase(create = false, migrate = false) ?: fail()
        val claim = db.useDatabase { database ->
            database.rawQuery(
                "SELECT CASE WHEN length(CAST(c.ref AS BLOB)) = 64 THEN c.ref END, " +
                    "CASE WHEN length(CAST(c.wire_digest AS BLOB)) = 64 THEN c.wire_digest END, c.trust_version " +
                    "FROM joined_pair_claims c JOIN key_packages k ON c.ref = k.ref " +
                    "WHERE c.pair_scope_digest = ? AND k.digest = c.wire_digest AND k.trust_version = c.trust_version " +
                    "AND typeof(k.ref) = 'text' AND typeof(k.digest) = 'text' AND typeof(k.trust_version) = 'integer' " +
                    "AND k.status = 'consumed' AND typeof(k.status) = 'text' AND k.wire IS NULL AND k.sealed IS NULL LIMIT 2",
                arrayOf(expectedPairScopeDigest),
            ).use { cursor ->
                if (!cursor.moveToFirst() || cursor.getType(0) != Cursor.FIELD_TYPE_STRING ||
                    cursor.getType(1) != Cursor.FIELD_TYPE_STRING || cursor.getType(2) != Cursor.FIELD_TYPE_INTEGER
                ) fail()
                val result = PairClaim(scopeId, cursor.getString(0), cursor.getString(1), cursor.getLong(2), expectedPairScopeDigest)
                validateClaim(result)
                if (cursor.moveToNext()) fail()
                result
            }
        }
        checkSession()
        claim
    }

    private fun checkClaimSession() {
        try {
            checkSession()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            fail()
        }
    }

    private fun validateClaim(claim: PairClaim) {
        if (claim.scopeId != scopeId) fail()
        requireRef(claim.ref)
        requireRef(claim.pairScopeDigest)
        requireDigest(claim.wireDigest)
        requireVersion(claim.trustVersion)
    }

    /**
     * Verifies the exact terminal consumed linkage for a future pair install.
     * The caller supplies the protected scope, reference, wire digest and
     * trust version captured before consumption, never values inferred from
     * the pair record being installed. Reads metadata only (no wire or sealed
     * value is selected); missing, pending, retired, malformed or conflicting
     * rows fail closed. No database or package is created or consumed here.
     *
     * This is not a reservation or authorization to install/retry a Welcome:
     * the caller must still hold the exclusive install ownership, enforce a
     * unique consumed-reference binding in durable pair state and check the
     * current trust/lifecycle before release. It does not prevent whole-store
     * rollback by a privileged filesystem owner.
     */
    internal suspend fun requireConsumedLink(
        expectedScopeId: String,
        ref: String,
        expectedWireDigest: String,
        consumedTrustVersion: Long,
    ) = locked {
        if (scopeId != expectedScopeId) fail()
        requireRef(ref)
        requireDigest(expectedWireDigest)
        requireVersion(consumedTrustVersion)
        val db = openDatabase(create = false) ?: fail()
        db.useDatabase { database ->
            // Return a constant, rather than loading any rejected row's data.
            database.rawQuery(
                "SELECT CASE WHEN digest COLLATE BINARY = ? AND trust_version = ? " +
                    "AND typeof(ref) = 'text' AND typeof(digest) = 'text' " +
                    "AND typeof(trust_version) = 'integer' " +
                    "AND status COLLATE BINARY = 'consumed' AND typeof(status) = 'text' " +
                    "AND wire IS NULL AND sealed IS NULL THEN 1 ELSE 0 END " +
                    "FROM key_packages WHERE ref COLLATE BINARY = ? LIMIT 2",
                arrayOf(expectedWireDigest, consumedTrustVersion.toString(), ref),
            ).use { cursor ->
                if (!cursor.moveToFirst() || cursor.getInt(0) != 1 || cursor.moveToNext()) fail()
            }
        }
        checkSession()
    }

    /**
     * Retires only pending rows below [currentTrustedVersion], retaining their
     * immutable ref, digest and version as terminal tombstones. Returns the
     * number of rows transitioned.
     */
    suspend fun retireObsolete(currentTrustedVersion: Long): Int = locked {
        requireVersion(currentTrustedVersion)
        val db = openDatabase(create = false) ?: return@locked 0
        db.useDatabase { database ->
            inTransaction(database) {
                database.compileStatement(
                    "UPDATE key_packages SET status = 'retired', wire = NULL, sealed = NULL " +
                        "WHERE status = 'pending' AND trust_version < ?",
                ).use { statement ->
                    statement.bindLong(1, currentTrustedVersion)
                    statement.executeUpdateDelete()
                }
            }
        }
    }

    private suspend fun <T> locked(action: () -> T): T = withContext(io) {
        stripe.withLock {
            try {
                withFileLock {
                    checkSession()
                    action()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: KeyPackageJournalException) {
                throw e
            } catch (e: Exception) {
                throw KeyPackageJournalException()
            }
        }
    }

    private fun <T> withFileLock(action: () -> T): T {
        ensureDirectory()
        return RandomAccessFile(lockFile, "rw").use { handle ->
            val lock = try {
                handle.channel.tryLock()
            } catch (_: OverlappingFileLockException) {
                null
            } ?: fail()
            lock.use { action() }
        }
    }

    private fun ensureDirectory() {
        if (!root.isDirectory) {
            root.mkdirs()
            if (!root.isDirectory) fail()
        }
    }

    private fun openDatabase(create: Boolean, migrate: Boolean = true): SQLiteDatabase? {
        val existed = databaseFile.exists()
        if (existed && !databaseFile.isFile) fail()
        if (File(databaseFile.path + "-wal").exists() || File(databaseFile.path + "-shm").exists()) fail()
        if (!existed && File(databaseFile.path + "-journal").exists()) fail()
        if (!existed && !create) return null
        ensureDirectory()
        val flags = if (existed) {
            SQLiteDatabase.OPEN_READWRITE
        } else {
            SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.CREATE_IF_NECESSARY
        }
        val database = SQLiteDatabase.openDatabase(
            databaseFile.path,
            null,
            flags,
            DATABASE_ERROR_HANDLER,
        )
        try {
            configure(database)
            if (!existed) createSchema(database)
            else if (migrate && pragmaInt(database, "PRAGMA user_version") == 1) migrateV1(database)
            validateSchema(database)
            return database
        } catch (e: Exception) {
            try {
                database.close()
            } catch (_: Exception) {
                // The original failure remains the fixed journal rejection.
            }
            throw e
        }
    }

    private fun configure(database: SQLiteDatabase) {
        val currentMode = pragmaString(database, "PRAGMA journal_mode") ?: fail()
        if (currentMode.equals("wal", ignoreCase = true)) fail()
        val mode = pragmaString(database, "PRAGMA journal_mode = DELETE") ?: fail()
        if (!mode.equals("delete", ignoreCase = true)) fail()
        database.execSQL("PRAGMA synchronous = FULL")
        if (pragmaInt(database, "PRAGMA synchronous") != 2) fail()
        database.setForeignKeyConstraintsEnabled(true)
        database.execSQL("PRAGMA recursive_triggers = ON")
        try {
            database.execSQL("PRAGMA secure_delete = ON")
        } catch (_: Exception) {
            // Best effort only; physical erasure is not claimed.
        }
        try {
            database.execSQL("PRAGMA temp_store = MEMORY")
        } catch (_: Exception) {
            // Avoid plaintext temp files where supported.
        }
    }

    private fun metaSql(version: Int): String =
        "CREATE TABLE journal_meta (" +
            "id INTEGER PRIMARY KEY NOT NULL CHECK(id = 1), " +
            "scope TEXT NOT NULL, " +
            "schema_version INTEGER NOT NULL CHECK(schema_version = $version))"

    private val packageSql =
        "CREATE TABLE key_packages (" +
            "ref TEXT PRIMARY KEY NOT NULL " +
            "CHECK(length(ref) = 64 AND ref NOT GLOB '*[^0-9a-f]*'), " +
            "digest TEXT NOT NULL UNIQUE " +
            "CHECK(length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'), " +
            "trust_version INTEGER NOT NULL CHECK(trust_version > 0), " +
            "wire BLOB, sealed BLOB, " +
            "status TEXT NOT NULL CHECK(status IN ('pending', 'consumed', 'retired')), " +
            "CHECK((status = 'pending' AND wire IS NOT NULL " +
            "AND length(wire) BETWEEN 1 AND $MAX_WIRE_BYTES " +
            "AND sealed IS NOT NULL " +
            "AND length(sealed) BETWEEN $MIN_SEALED_BYTES AND $MAX_SEALED_BYTES " +
            "AND substr(sealed, 1, 1) = X'01') " +
            "OR (status IN ('consumed', 'retired') AND wire IS NULL AND sealed IS NULL)))"

    private val packageUpdateSql =
        "CREATE TRIGGER key_packages_immutable_update BEFORE UPDATE ON key_packages " +
            "WHEN OLD.status <> 'pending' " +
            "OR NEW.status NOT IN ('consumed', 'retired') " +
            "OR NEW.ref <> OLD.ref OR NEW.digest <> OLD.digest " +
            "OR NEW.trust_version <> OLD.trust_version " +
            "BEGIN SELECT RAISE(ABORT, 'immutable key package row'); END"

    private val packageDeleteSql =
        "CREATE TRIGGER key_packages_no_delete BEFORE DELETE ON key_packages " +
            "BEGIN SELECT RAISE(ABORT, 'immutable key package row'); END"

    private val claimSql =
        "CREATE TABLE joined_pair_claims (" +
            "ref TEXT PRIMARY KEY NOT NULL REFERENCES key_packages(ref) " +
            "CHECK(typeof(ref) = 'text' AND length(ref) = 64 AND length(CAST(ref AS BLOB)) = 64 " +
            "AND ref NOT GLOB '*[^0-9a-f]*' AND ref <> '$ZERO_DIGEST'), " +
            "pair_scope_digest TEXT NOT NULL UNIQUE " +
            "CHECK(typeof(pair_scope_digest) = 'text' AND length(pair_scope_digest) = 64 " +
            "AND length(CAST(pair_scope_digest AS BLOB)) = 64 " +
            "AND pair_scope_digest NOT GLOB '*[^0-9a-f]*' AND pair_scope_digest <> '$ZERO_DIGEST'), " +
            "wire_digest TEXT NOT NULL CHECK(typeof(wire_digest) = 'text' AND length(wire_digest) = 64 " +
            "AND length(CAST(wire_digest AS BLOB)) = 64 AND wire_digest NOT GLOB '*[^0-9a-f]*'), " +
            "trust_version INTEGER NOT NULL CHECK(typeof(trust_version) = 'integer' AND trust_version > 0))"

    private val claimInsertSql =
        "CREATE TRIGGER joined_pair_claims_insert_guard BEFORE INSERT ON joined_pair_claims " +
            "WHEN (SELECT COUNT(*) FROM joined_pair_claims) >= $MAX_PAIR_CLAIMS OR NOT EXISTS (" +
            "SELECT 1 FROM key_packages WHERE ref = NEW.ref AND digest = NEW.wire_digest " +
            "AND trust_version = NEW.trust_version AND status = 'consumed' AND wire IS NULL AND sealed IS NULL) " +
            "BEGIN SELECT RAISE(ABORT, 'claim unavailable'); END"

    private val claimUpdateSql =
        "CREATE TRIGGER joined_pair_claims_no_update BEFORE UPDATE ON joined_pair_claims " +
            "BEGIN SELECT RAISE(ABORT, 'immutable pair claim'); END"

    private val claimDeleteSql =
        "CREATE TRIGGER joined_pair_claims_no_delete BEFORE DELETE ON joined_pair_claims " +
            "BEGIN SELECT RAISE(ABORT, 'immutable pair claim'); END"

    private fun createMeta(database: SQLiteDatabase, version: Int) {
        database.execSQL(metaSql(version))
        database.execSQL(
            "INSERT INTO journal_meta (id, scope, schema_version) VALUES (1, ?, $version)",
            arrayOf(scopeId),
        )
    }

    private fun createClaims(database: SQLiteDatabase) {
        listOf(claimSql, claimInsertSql, claimUpdateSql, claimDeleteSql).forEach { database.execSQL(it) }
    }

    private fun createSchema(database: SQLiteDatabase) {
        database.beginTransaction()
        try {
            createMeta(database, SCHEMA_VERSION)
            listOf(packageSql, packageUpdateSql, packageDeleteSql).forEach { database.execSQL(it) }
            createClaims(database)
            database.execSQL("PRAGMA user_version = $SCHEMA_VERSION")
            validateSchema(database, SCHEMA_VERSION)
            database.setTransactionSuccessful()
        } finally {
            database.endTransaction()
        }
    }

    /** Exact v1 -> v2 migration in the original file; never restores old packages. */
    private fun migrateV1(database: SQLiteDatabase) = inTransaction(database) {
        validateSchema(database, 1)
        createClaims(database)
        database.execSQL("DROP TABLE journal_meta")
        createMeta(database, SCHEMA_VERSION)
        database.execSQL("PRAGMA user_version = $SCHEMA_VERSION")
        validateSchema(database, SCHEMA_VERSION)
    }

    private data class SchemaObject(val type: String, val table: String, val sql: String?)

    private fun validateSchema(database: SQLiteDatabase, version: Int = SCHEMA_VERSION) {
        if (pragmaInt(database, "PRAGMA user_version") != version || version !in 1..SCHEMA_VERSION) fail()
        if (pragmaInt(database, "PRAGMA foreign_keys") != 1 ||
            pragmaInt(database, "PRAGMA recursive_triggers") != 1 ||
            pragmaInt(database, "PRAGMA ignore_check_constraints") != 0 ||
            pragmaInt(database, "PRAGMA writable_schema") != 0
        ) fail()
        database.rawQuery("PRAGMA database_list", null).use { cursor ->
            val names = mutableSetOf<String>()
            while (cursor.moveToNext()) {
                val name = cursor.getString(1) ?: fail()
                if (name !in setOf("main", "temp") || !names.add(name)) fail()
            }
            if ("main" !in names) fail()
        }
        database.rawQuery("SELECT 1 FROM temp.sqlite_master LIMIT 1", null).use { cursor ->
            if (cursor.moveToFirst()) fail()
        }
        database.rawQuery("SELECT id, scope, schema_version FROM journal_meta LIMIT 2", null).use { cursor ->
            if (!cursor.moveToFirst() || cursor.getType(0) != Cursor.FIELD_TYPE_INTEGER ||
                cursor.getLong(0) != 1L || cursor.getType(1) != Cursor.FIELD_TYPE_STRING ||
                cursor.getString(1) != scopeId || cursor.getType(2) != Cursor.FIELD_TYPE_INTEGER ||
                cursor.getLong(2) != version.toLong() || cursor.moveToNext()
            ) fail()
        }
        val expected = mutableMapOf(
            "journal_meta" to SchemaObject("table", "journal_meta", metaSql(version)),
            "key_packages" to SchemaObject("table", "key_packages", packageSql),
            "key_packages_immutable_update" to SchemaObject("trigger", "key_packages", packageUpdateSql),
            "key_packages_no_delete" to SchemaObject("trigger", "key_packages", packageDeleteSql),
            "sqlite_autoindex_key_packages_1" to SchemaObject("index", "key_packages", null),
            "sqlite_autoindex_key_packages_2" to SchemaObject("index", "key_packages", null),
        )
        if (version == SCHEMA_VERSION) {
            expected += mapOf(
                "joined_pair_claims" to SchemaObject("table", "joined_pair_claims", claimSql),
                "joined_pair_claims_insert_guard" to SchemaObject("trigger", "joined_pair_claims", claimInsertSql),
                "joined_pair_claims_no_update" to SchemaObject("trigger", "joined_pair_claims", claimUpdateSql),
                "joined_pair_claims_no_delete" to SchemaObject("trigger", "joined_pair_claims", claimDeleteSql),
                "sqlite_autoindex_joined_pair_claims_1" to SchemaObject("index", "joined_pair_claims", null),
                "sqlite_autoindex_joined_pair_claims_2" to SchemaObject("index", "joined_pair_claims", null),
            )
        }
        val maximumRows = expected.size + 1
        var sawMetadata = false
        database.rawQuery(
            "SELECT CASE WHEN length(type) <= 16 THEN type END, " +
                "CASE WHEN length(CAST(name AS BLOB)) <= 128 THEN name END, " +
                "CASE WHEN length(CAST(tbl_name AS BLOB)) <= 128 THEN tbl_name END, " +
                "CASE WHEN length(CAST(sql AS BLOB)) <= 8192 THEN sql END " +
                "FROM main.sqlite_master LIMIT ${maximumRows + 1}",
            null,
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val type = cursor.getString(0) ?: fail()
                val name = cursor.getString(1) ?: fail()
                val table = cursor.getString(2) ?: fail()
                val sql = cursor.getString(3)?.trim()
                if (type == "table" && name == ANDROID_METADATA && table == ANDROID_METADATA && sql != null) {
                    if (sawMetadata) fail()
                    sawMetadata = true
                    continue
                }
                val entry = expected.remove(name) ?: fail()
                if (type != entry.type || table != entry.table || sql != entry.sql) fail()
            }
        }
        if (expected.isNotEmpty()) fail()
    }

    private fun <T> inTransaction(database: SQLiteDatabase, action: () -> T): T {
        database.beginTransaction()
        try {
            val result = action()
            checkSession()
            database.setTransactionSuccessful()
            return result
        } finally {
            database.endTransaction()
        }
    }

    private data class Row(
        val ref: String,
        val digest: String,
        val trustVersion: Long,
        val status: String,
        val wire: ByteArray?,
        val sealed: ByteArray?,
    )

    private fun findExisting(database: SQLiteDatabase, ref: String, digest: String): Row? {
        var row: Row? = null
        database.rawQuery(
            "SELECT $ROW_COLUMNS FROM key_packages WHERE ref = ? OR digest = ? LIMIT 2",
            arrayOf(ref, digest),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val existing = row
                if (existing != null) {
                    existing.wire?.fill(0)
                    existing.sealed?.fill(0)
                    fail()
                }
                row = cursor.toRow()
            }
        }
        return row
    }

    private fun findRow(database: SQLiteDatabase, ref: String): Row? {
        var row: Row? = null
        database.rawQuery(
            "SELECT $ROW_COLUMNS FROM key_packages WHERE ref = ? LIMIT 2",
            arrayOf(ref),
        ).use { cursor ->
            if (cursor.moveToFirst()) {
                val first = cursor.toRow()
                if (first.ref != ref) {
                    first.wire?.fill(0)
                    first.sealed?.fill(0)
                    fail()
                }
                row = first
            }
            if (cursor.moveToNext()) {
                val selected = row
                selected?.wire?.fill(0)
                selected?.sealed?.fill(0)
                fail()
            }
        }
        return row
    }

    private fun Cursor.toRow(): Row {
        if (getType(0) != Cursor.FIELD_TYPE_STRING ||
            getType(1) != Cursor.FIELD_TYPE_STRING ||
            getType(2) != Cursor.FIELD_TYPE_INTEGER ||
            getType(3) != Cursor.FIELD_TYPE_STRING ||
            getType(4) != Cursor.FIELD_TYPE_STRING ||
            getType(5) != Cursor.FIELD_TYPE_STRING
        ) {
            fail()
        }
        val ref = getString(0) ?: fail()
        val digest = getString(1) ?: fail()
        val trustVersion = getLong(2)
        val status = getString(3) ?: fail()
        val wireType = getString(4) ?: fail()
        val sealedType = getString(5) ?: fail()
        requireRef(ref)
        requireDigest(digest)
        if (trustVersion <= 0L || status !in STATUSES) fail()
        if (status == PENDING) {
            if (wireType != "blob" || sealedType != "blob" ||
                getType(6) != Cursor.FIELD_TYPE_BLOB ||
                getType(7) != Cursor.FIELD_TYPE_BLOB
            ) {
                fail()
            }
            val wire = getBlob(6) ?: fail()
            val sealed = getBlob(7) ?: fail()
            try {
                requireWire(wire)
                requireSealed(sealed)
            } catch (e: KeyPackageJournalException) {
                wire.fill(0)
                sealed.fill(0)
                throw e
            }
            return Row(ref, digest, trustVersion, status, wire, sealed)
        }
        if (wireType != "null" || sealedType != "null" ||
            getType(6) != Cursor.FIELD_TYPE_NULL ||
            getType(7) != Cursor.FIELD_TYPE_NULL
        ) {
            fail()
        }
        return Row(ref, digest, trustVersion, status, null, null)
    }

    private fun countPending(database: SQLiteDatabase): Long {
        database.rawQuery("SELECT COUNT(*) FROM key_packages WHERE status = 'pending'", null).use { cursor ->
            if (!cursor.moveToFirst()) fail()
            return cursor.getLong(0)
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

    private fun requireRef(ref: String) {
        if (ref.length != 64 || ref.all { it == '0' } ||
            ref.any { it !in '0'..'9' && it !in 'a'..'f' }
        ) {
            fail()
        }
    }

    private fun requireDigest(digest: String) {
        if (digest.length != 64 || digest.any { it !in '0'..'9' && it !in 'a'..'f' }) fail()
    }

    private fun requireVersion(version: Long) {
        if (version <= 0L) fail()
    }

    private fun requireWire(wire: ByteArray) {
        if (wire.size !in 1..MAX_WIRE_BYTES) fail()
    }

    private fun requireSealed(sealed: ByteArray) {
        if (sealed.size !in MIN_SEALED_BYTES..MAX_SEALED_BYTES || sealed[0] != SEALED_VERSION) fail()
    }

    private fun fail(): Nothing = throw KeyPackageJournalException()

    companion object {
        const val SCHEMA_VERSION = 2
        const val MAX_PAIR_CLAIMS = 128
        private const val ZERO_DIGEST = "0000000000000000000000000000000000000000000000000000000000000000"
        const val MAX_PENDING = 16
        const val MAX_WIRE_BYTES = 16 * 1024
        const val MIN_SEALED_BYTES = 30
        const val MAX_SEALED_BYTES = 64 * 1024
        private const val SEALED_VERSION: Byte = 1
        private const val PENDING = "pending"
        private const val ANDROID_METADATA = "android_metadata"
        private val STATUSES = setOf(PENDING, "consumed", "retired")
        private val ROW_COLUMNS =
            "ref, digest, trust_version, status, typeof(wire), typeof(sealed), " +
                "CASE WHEN typeof(wire) = 'blob' AND length(wire) BETWEEN 1 AND $MAX_WIRE_BYTES " +
                "THEN wire ELSE NULL END, " +
                "CASE WHEN typeof(sealed) = 'blob' AND length(sealed) BETWEEN $MIN_SEALED_BYTES " +
                "AND $MAX_SEALED_BYTES THEN sealed ELSE NULL END"
        private val DATABASE_ERROR_HANDLER = object : DatabaseErrorHandler {
            override fun onCorruption(dbObj: SQLiteDatabase) {
                throw SQLiteDatabaseCorruptException()
            }
        }
        // Fixed stripes keep in-process serialization bounded; the OS file
        // lock still enforces one owner across processes.
        private val PROCESS_LOCKS = Array(64) { Mutex() }
    }
}
