package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import kotlinx.coroutines.CancellationException

/** Generic schema rejection without database, SQL, schema or record details. */
internal class PairStateJournalSchemaException :
    Exception("pair state journal schema unavailable")

/**
 * Internal, unactivated prototype for the private pair-state journal schema v1.
 *
 * This object owns only static schema creation and verification. It never opens
 * a database file, acquires the owner lock, accesses wrapping keys, integrates
 * with application lifecycle or UI, performs record operations, or handles
 * credentials. The caller must provide a protected no-backup path, serialize
 * access with [PairStateOwnerLock] or an equivalent owner protocol, enforce its
 * own SQLite open/journal policy, and validate opaque sealed/envelope bytes,
 * their digests, durable pair state/result, expected generations and commit
 * outcomes before and after using the schema.
 *
 * Both [create] and [validate] require an active caller-owned transaction and
 * fail unless `foreign_keys` and `recursive_triggers` are ON, check constraints
 * are enabled, writable_schema is OFF, and neither attached nor temporary
 * schema objects can shadow the main schema.
 * Recursive triggers prevent `INSERT OR REPLACE` from bypassing the immutable
 * row delete guards. Schema creation and explicit migrations set only
 * `user_version` inside the caller-owned transaction. Neither operation opens or commits a
 * transaction, and neither silently repairs a mismatching schema.
 *
 * Validation compares exact `sqlite_master` type, name, table and stored SQL
 * for every expected table and trigger, trimming only surrounding whitespace
 * from the stored SQL. Unknown non-system objects and altered definitions are
 * rejected. Only these platform/implicit exceptions are excluded:
 * - a table named exactly `android_metadata` (platform-owned; its definition
 *   and contents are not validated: documented limitation);
 * - the actual implicit SQLite autoindexes for the two composite primary keys
 *   (`sqlite_autoindex_outbox_1` and `sqlite_autoindex_inbox_1`, with null SQL
 *   and their expected table names; SQLite's internal naming is a documented
 *   limitation).
 *
 * Failures throw a generic [PairStateJournalSchemaException] with no cause or
 * details. Coroutine cancellation is rethrown unchanged.
 */
internal object PairStateJournalSchema {
    const val SCHEMA_VERSION = 1
    const val JOIN_PENDING_SCHEMA_VERSION = 2
    const val DELIVERY_JOIN_PENDING_SCHEMA_VERSION = 3
    const val HISTORICAL_ACK_OBSERVATION_SCHEMA_VERSION = 4
    const val OWNER_PUBLISH_PENDING_SCHEMA_VERSION = 5
    internal const val HISTORICAL_ACK_SEALED_BYTES = 140

    private const val ANDROID_METADATA = "android_metadata"
    private const val MAX_SEALED_STATE_BYTES = 1024 * 1024
    private const val MAX_OUTBOX_ENVELOPE_BYTES = 64 * 1024
    private const val MAX_INBOX_SEALED_BYTES = 1024 * 1024
    private const val MAX_OUTBOX_ROWS_PER_PAIR = 16
    private const val MAX_INBOX_ROWS_PER_PAIR = 16
    private const val MAX_SQLITE_GENERATION = 9223372036854775807L
    private const val ZERO_DIGEST = "0000000000000000000000000000000000000000000000000000000000000000"
    private const val MAX_SCHEMA_SQL_BYTES = 8192
    private const val NIL_UUID = "00000000-0000-0000-0000-000000000000"

    // ASCII 8-4-4-4-12 lowercase hexadecimal UUID shape. GLOB is case-sensitive.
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

    private fun joinDigestCheck(column: String, nonzero: Boolean = false): String =
        "typeof($column) = 'text' AND length($column) = 64 AND " +
            "length(CAST($column AS BLOB)) = 64 AND $column NOT GLOB '*[^0-9a-f]*'" +
            (if (nonzero) " AND $column <> '$ZERO_DIGEST'" else "")

    /** The state and immutable join-ack-pending marker are one SQLite row. */
    private val CREATE_JOIN_PENDING_STATE_SQL =
        "CREATE TABLE pair_state (" +
            "id INTEGER PRIMARY KEY NOT NULL CHECK(typeof(id) = 'integer' AND id = 1), " +
            "scope_digest TEXT NOT NULL CHECK(${joinDigestCheck("scope_digest", true)}), " +
            "generation INTEGER NOT NULL CHECK(typeof(generation) = 'integer' AND generation = 1), " +
            "sealed_digest TEXT NOT NULL CHECK(${joinDigestCheck("sealed_digest")}), " +
            "sealed BLOB NOT NULL CHECK(typeof(sealed) = 'blob' AND length(sealed) BETWEEN 1 AND $MAX_SEALED_STATE_BYTES), " +
            "consumed_ref TEXT NOT NULL CHECK(${joinDigestCheck("consumed_ref", true)}), " +
            "wire_digest TEXT NOT NULL CHECK(${joinDigestCheck("wire_digest")}), " +
            "consumed_trust_version INTEGER NOT NULL CHECK(typeof(consumed_trust_version) = 'integer' AND consumed_trust_version > 0), " +
            "epoch BLOB NOT NULL CHECK(typeof(epoch) = 'blob' AND length(epoch) = 8), " +
            "native_scope_digest TEXT NOT NULL CHECK(${joinDigestCheck("native_scope_digest", true)}), " +
            "ack_id TEXT NOT NULL CHECK(${joinDigestCheck("ack_id")}), " +
            "phase TEXT NOT NULL CHECK(typeof(phase) = 'text' AND phase = 'join-ack-pending'))"

    // Delivery-bound generation-1 state. Binding and signed owner-manifest
    // digest are authenticated by the native AAD, not merely SQLite metadata.
    // No v1/v2 row may be upgraded into a delivery acknowledgement.
    private val CREATE_DELIVERY_JOIN_PENDING_STATE_SQL =
        CREATE_JOIN_PENDING_STATE_SQL.removeSuffix(")") +
            ", delivery_binding TEXT NOT NULL CHECK(${joinDigestCheck("delivery_binding", true)}), " +
            "manifest_digest TEXT NOT NULL CHECK(${joinDigestCheck("manifest_digest", true)}), " +
            "owner_trust_version INTEGER NOT NULL CHECK(typeof(owner_trust_version) = 'integer' AND owner_trust_version > 0))"

    // Historical observation only; original v3 immutable pending state,
    // message guards and expected implicit indexes are retained unchanged.
    private fun observationUuidCheck(column: String): String =
        "typeof($column) = 'text' AND length($column) = 36 AND length(CAST($column AS BLOB)) = 36 AND " +
            "$column <> '$NIL_UUID' AND $column GLOB '$UUID_GLOB'"

    /** Fresh owner-only row; remote consumed reference is not a local device claim. */
    private val CREATE_OWNER_PENDING_STATE_SQL =
        "CREATE TABLE pair_state (" +
            "id INTEGER PRIMARY KEY NOT NULL CHECK(typeof(id) = 'integer' AND id = 1), " +
            "scope_digest TEXT NOT NULL CHECK(${joinDigestCheck("scope_digest", true)}), " +
            "generation INTEGER NOT NULL CHECK(typeof(generation) = 'integer' AND generation = 1), " +
            "epoch INTEGER NOT NULL CHECK(typeof(epoch) = 'integer' AND epoch = 1), " +
            "phase TEXT NOT NULL CHECK(typeof(phase) = 'text' AND phase = 'owner-publish-pending'), " +
            "deployment TEXT NOT NULL CHECK(${observationUuidCheck("deployment")}), " +
            "family TEXT NOT NULL CHECK(${observationUuidCheck("family")}), " +
            "bound_at INTEGER NOT NULL CHECK(typeof(bound_at) = 'integer' AND bound_at > 0), " +
            "expires_at INTEGER NOT NULL CHECK(typeof(expires_at) = 'integer' AND expires_at > bound_at AND expires_at - bound_at <= 86400000000), " +
            "delivery_binding TEXT NOT NULL CHECK(${joinDigestCheck("delivery_binding", true)}), " +
            "remote_ref TEXT NOT NULL CHECK(${joinDigestCheck("remote_ref", true)}), " +
            "remote_wire_digest TEXT NOT NULL CHECK(${joinDigestCheck("remote_wire_digest", true)}), " +
            "owner_trust_version INTEGER NOT NULL CHECK(typeof(owner_trust_version) = 'integer' AND owner_trust_version > 0), " +
            "recipient_trust_version INTEGER NOT NULL CHECK(typeof(recipient_trust_version) = 'integer' AND recipient_trust_version > 0), " +
            "manifest_digest TEXT NOT NULL CHECK(${joinDigestCheck("manifest_digest", true)}), " +
            "sealed_digest TEXT NOT NULL CHECK(${joinDigestCheck("sealed_digest", true)}), " +
            "sealed BLOB NOT NULL CHECK(typeof(sealed) = 'blob' AND length(sealed) BETWEEN 1 AND $MAX_SEALED_STATE_BYTES), " +
            "commit_wire BLOB NOT NULL CHECK(typeof(commit_wire) = 'blob' AND length(commit_wire) BETWEEN 1 AND 131072), " +
            "welcome_wire BLOB NOT NULL CHECK(typeof(welcome_wire) = 'blob' AND length(welcome_wire) BETWEEN 1 AND 65536), " +
            "tree_wire BLOB NOT NULL CHECK(typeof(tree_wire) = 'blob' AND length(tree_wire) BETWEEN 1 AND 131072))"

    private const val CREATE_OWNER_PENDING_NO_UPDATE_SQL =
        "CREATE TRIGGER pair_state_owner_pending_no_update BEFORE UPDATE ON pair_state " +
            "BEGIN SELECT RAISE(ABORT, 'owner pending'); END"

    private const val CREATE_OWNER_PENDING_NO_REPLACE_SQL =
        "CREATE TRIGGER pair_state_owner_pending_no_replace BEFORE INSERT ON pair_state " +
            "WHEN EXISTS (SELECT 1 FROM pair_state) BEGIN SELECT RAISE(ABORT, 'owner pending'); END"

    private val CREATE_HISTORICAL_ACK_OBSERVATION_SQL =
        "CREATE TABLE pair_ack_observation (" +
            "id INTEGER PRIMARY KEY NOT NULL CHECK(typeof(id) = 'integer' AND id = 1) REFERENCES pair_state(id), " +
            "deployment TEXT NOT NULL CHECK(${observationUuidCheck("deployment")}), " +
            "family TEXT NOT NULL CHECK(${observationUuidCheck("family")}), " +
            "sealed BLOB NOT NULL CHECK(typeof(sealed) = 'blob' AND length(sealed) = $HISTORICAL_ACK_SEALED_BYTES))"

    private const val CREATE_HISTORICAL_ACK_NO_UPDATE_SQL =
        "CREATE TRIGGER pair_ack_observation_no_update BEFORE UPDATE ON pair_ack_observation " +
            "BEGIN SELECT RAISE(ABORT, 'historical observation'); END"

    private const val CREATE_HISTORICAL_ACK_NO_DELETE_SQL =
        "CREATE TRIGGER pair_ack_observation_no_delete BEFORE DELETE ON pair_ack_observation " +
            "BEGIN SELECT RAISE(ABORT, 'historical observation'); END"

    private const val CREATE_JOIN_PENDING_NO_UPDATE_SQL =
        "CREATE TRIGGER pair_state_join_pending_no_update BEFORE UPDATE ON pair_state " +
            "BEGIN SELECT RAISE(ABORT, 'join pending'); END"

    private const val CREATE_JOIN_PENDING_NO_OUTBOX_SQL =
        "CREATE TRIGGER outbox_join_pending_no_insert BEFORE INSERT ON outbox " +
            "BEGIN SELECT RAISE(ABORT, 'join pending'); END"

    private const val CREATE_JOIN_PENDING_NO_INBOX_SQL =
        "CREATE TRIGGER inbox_join_pending_no_insert BEFORE INSERT ON inbox " +
            "BEGIN SELECT RAISE(ABORT, 'join pending'); END"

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

    private data class ExpectedObject(
        val type: String,
        val name: String,
        val tableName: String,
        val sql: String,
    )

    private data class SchemaRow(
        val type: String,
        val name: String,
        val tableName: String,
        val sql: String?,
    )

    private val EXPECTED_TABLES = listOf(
        ExpectedObject("table", "pair_state", "pair_state", CREATE_PAIR_STATE_SQL),
        ExpectedObject("table", "outbox", "outbox", CREATE_OUTBOX_SQL),
        ExpectedObject("table", "inbox", "inbox", CREATE_INBOX_SQL),
    )

    private val EXPECTED_TRIGGERS = listOf(
        ExpectedObject(
            "trigger",
            "pair_state_scope_immutable",
            "pair_state",
            CREATE_PAIR_STATE_SCOPE_IMMUTABLE_SQL,
        ),
        ExpectedObject(
            "trigger",
            "pair_state_generation_guard",
            "pair_state",
            CREATE_PAIR_STATE_GENERATION_GUARD_SQL,
        ),
        ExpectedObject(
            "trigger",
            "pair_state_no_delete",
            "pair_state",
            CREATE_PAIR_STATE_NO_DELETE_SQL,
        ),
        ExpectedObject("trigger", "outbox_count_guard", "outbox", CREATE_OUTBOX_COUNT_GUARD_SQL),
        ExpectedObject(
            "trigger",
            "outbox_generation_guard",
            "outbox",
            CREATE_OUTBOX_GENERATION_GUARD_SQL,
        ),
        ExpectedObject("trigger", "outbox_no_update", "outbox", CREATE_OUTBOX_NO_UPDATE_SQL),
        ExpectedObject("trigger", "outbox_no_delete", "outbox", CREATE_OUTBOX_NO_DELETE_SQL),
        ExpectedObject("trigger", "inbox_count_guard", "inbox", CREATE_INBOX_COUNT_GUARD_SQL),
        ExpectedObject(
            "trigger",
            "inbox_generation_guard",
            "inbox",
            CREATE_INBOX_GENERATION_GUARD_SQL,
        ),
        ExpectedObject("trigger", "inbox_no_update", "inbox", CREATE_INBOX_NO_UPDATE_SQL),
        ExpectedObject("trigger", "inbox_no_delete", "inbox", CREATE_INBOX_NO_DELETE_SQL),
    )

    private val JOIN_PENDING_TABLES = EXPECTED_TABLES.map {
        if (it.name == "pair_state") it.copy(sql = CREATE_JOIN_PENDING_STATE_SQL) else it
    }

    private val JOIN_PENDING_TRIGGERS = EXPECTED_TRIGGERS.filterNot {
        it.name in setOf("pair_state_scope_immutable", "pair_state_generation_guard")
    } + listOf(
        ExpectedObject("trigger", "pair_state_join_pending_no_update", "pair_state", CREATE_JOIN_PENDING_NO_UPDATE_SQL),
        ExpectedObject("trigger", "outbox_join_pending_no_insert", "outbox", CREATE_JOIN_PENDING_NO_OUTBOX_SQL),
        ExpectedObject("trigger", "inbox_join_pending_no_insert", "inbox", CREATE_JOIN_PENDING_NO_INBOX_SQL),
    )

    private val JOIN_PENDING_OBJECTS =
        (JOIN_PENDING_TABLES + JOIN_PENDING_TRIGGERS).associateBy { it.type + ":" + it.name }

    private val DELIVERY_JOIN_PENDING_TABLES = JOIN_PENDING_TABLES.map {
        if (it.name == "pair_state") it.copy(sql = CREATE_DELIVERY_JOIN_PENDING_STATE_SQL) else it
    }
    private val DELIVERY_JOIN_PENDING_OBJECTS =
        (DELIVERY_JOIN_PENDING_TABLES + JOIN_PENDING_TRIGGERS).associateBy { it.type + ":" + it.name }

    private val HISTORICAL_ACK_ADDITIONS = listOf(
        ExpectedObject("table", "pair_ack_observation", "pair_ack_observation", CREATE_HISTORICAL_ACK_OBSERVATION_SQL),
        ExpectedObject("trigger", "pair_ack_observation_no_update", "pair_ack_observation", CREATE_HISTORICAL_ACK_NO_UPDATE_SQL),
        ExpectedObject("trigger", "pair_ack_observation_no_delete", "pair_ack_observation", CREATE_HISTORICAL_ACK_NO_DELETE_SQL),
    )

    private val HISTORICAL_ACK_OBJECTS = DELIVERY_JOIN_PENDING_OBJECTS +
        HISTORICAL_ACK_ADDITIONS.associateBy { it.type + ":" + it.name }

    private val OWNER_PENDING_TABLES = JOIN_PENDING_TABLES.map {
        if (it.name == "pair_state") it.copy(sql = CREATE_OWNER_PENDING_STATE_SQL) else it
    }
    private val OWNER_PENDING_TRIGGERS = JOIN_PENDING_TRIGGERS.filterNot {
        it.name == "pair_state_join_pending_no_update"
    } + listOf(
        ExpectedObject("trigger", "pair_state_owner_pending_no_update", "pair_state", CREATE_OWNER_PENDING_NO_UPDATE_SQL),
        ExpectedObject("trigger", "pair_state_owner_pending_no_replace", "pair_state", CREATE_OWNER_PENDING_NO_REPLACE_SQL),
    )
    private val OWNER_PENDING_OBJECTS =
        (OWNER_PENDING_TABLES + OWNER_PENDING_TRIGGERS).associateBy { it.type + ":" + it.name }

    private val EXPECTED_OBJECTS: Map<String, ExpectedObject> =
        (EXPECTED_TABLES + EXPECTED_TRIGGERS).associateBy { it.type + ":" + it.name }

    private val EXPECTED_IMPLICIT_INDEXES = mapOf(
        "sqlite_autoindex_outbox_1" to "outbox",
        "sqlite_autoindex_inbox_1" to "inbox",
    )

    /**
     * Creates the exact static schema v1 inside the caller's transaction.
     *
     * Requires valid connection flags, an active transaction, `user_version` 0
     * and no existing user schema objects (only exact-name `android_metadata`
     * is tolerated). Sets
     * `user_version` and then calls [validate]. Never begins, commits, rolls
     * back or repairs anything.
     */
    fun create(database: SQLiteDatabase) = guarded {
        requireCallerGuarantees(database)
        requireEmptyForCreate(database)
        EXPECTED_TABLES.forEach { expected -> database.execSQL(expected.sql) }
        EXPECTED_TRIGGERS.forEach { expected -> database.execSQL(expected.sql) }
        database.execSQL("PRAGMA main.user_version = $SCHEMA_VERSION")
        validate(database)
    }

    /**
     * Verifies schema v1, connection flags, and the exact static `sqlite_master`
     * definitions inside the caller's transaction. Does not mutate pragmas or
     * repair any mismatch.
     */
    fun validate(database: SQLiteDatabase) = guarded {
        validateInternal(database)
    }

    /** Creates join-only v2; no state row can be inserted without its lifecycle marker. */
    fun createJoinPending(database: SQLiteDatabase) = guarded {
        requireCallerGuarantees(database)
        requireEmptyForCreate(database)
        (JOIN_PENDING_TABLES + JOIN_PENDING_TRIGGERS).forEach { database.execSQL(it.sql) }
        database.execSQL("PRAGMA main.user_version = $JOIN_PENDING_SCHEMA_VERSION")
        validateJoinPending(database)
    }

    /** Both the schema migration and later initial state insertion belong to a caller-owned transaction. */
    fun migrateEmptyToJoinPending(database: SQLiteDatabase) = guarded {
        validate(database)
        // v1 was an unactivated prototype; no fabricated claim/ACK for existing state.
        for (table in listOf("outbox", "inbox", "pair_state")) {
            database.rawQuery("SELECT 1 FROM main.$table LIMIT 1", null).use { cursor ->
                if (cursor.moveToFirst()) fail()
            }
        }
        for (table in listOf("outbox", "inbox", "pair_state")) database.execSQL("DROP TABLE main.$table")
        database.execSQL("PRAGMA main.user_version = 0")
        createJoinPending(database)
    }

    /** Does not mean a pair has been installed or authorize ACK/application traffic. */
    fun validateJoinPending(database: SQLiteDatabase) = guarded {
        validateInternal(database, JOIN_PENDING_SCHEMA_VERSION, JOIN_PENDING_OBJECTS)
    }

    /** Fresh v3 only: never synthesize delivery provenance for legacy state. */
    fun createDeliveryJoinPending(database: SQLiteDatabase) = guarded {
        requireCallerGuarantees(database)
        requireEmptyForCreate(database)
        (DELIVERY_JOIN_PENDING_TABLES + JOIN_PENDING_TRIGGERS).forEach { database.execSQL(it.sql) }
        database.execSQL("PRAGMA main.user_version = $DELIVERY_JOIN_PENDING_SCHEMA_VERSION")
        validateDeliveryJoinPending(database)
    }

    fun validateDeliveryJoinPending(database: SQLiteDatabase) = guarded {
        validateInternal(database, DELIVERY_JOIN_PENDING_SCHEMA_VERSION, DELIVERY_JOIN_PENDING_OBJECTS)
    }

    /** Fresh owner-only schema. Never migrate, reinterpret or accept recipient v1-v4. */
    internal fun createOwnerPublishPending(database: SQLiteDatabase) = guarded {
        requireCallerGuarantees(database)
        requireEmptyForCreate(database)
        (OWNER_PENDING_TABLES + OWNER_PENDING_TRIGGERS).forEach { database.execSQL(it.sql) }
        database.execSQL("PRAGMA main.user_version = $OWNER_PUBLISH_PENDING_SCHEMA_VERSION")
        validateOwnerPublishPending(database)
    }

    internal fun validateOwnerPublishPending(database: SQLiteDatabase) = guarded {
        validateInternal(database, OWNER_PUBLISH_PENDING_SCHEMA_VERSION, OWNER_PENDING_OBJECTS)
    }

    /** Adds only static v4 objects inside an exact caller-owned v3 transaction.
     * The journal still must insert/authenticate the single observation before commit. */
    internal fun addHistoricalAckObservationObjects(database: SQLiteDatabase) = guarded {
        validateDeliveryJoinPending(database)
        HISTORICAL_ACK_ADDITIONS.forEach { database.execSQL(it.sql) }
    }

    /** Caller owns the transaction and authenticated row insertion/readback. */
    internal fun finishHistoricalAckObservation(database: SQLiteDatabase) = guarded {
        requireCallerGuarantees(database)
        if (pragmaInt(database, "PRAGMA main.user_version") != DELIVERY_JOIN_PENDING_SCHEMA_VERSION) fail()
        database.execSQL("PRAGMA main.user_version = $HISTORICAL_ACK_OBSERVATION_SCHEMA_VERSION")
        validateHistoricalAckObservation(database)
    }

    internal fun validateHistoricalAckObservation(database: SQLiteDatabase) = guarded {
        validateInternal(database, HISTORICAL_ACK_OBSERVATION_SCHEMA_VERSION, HISTORICAL_ACK_OBJECTS)
    }

    /** Only the separately scoped concrete historical resolver uses this. */
    internal fun validateDeliveryOrHistoricalObservation(database: SQLiteDatabase): Int = guarded {
        val version = pragmaInt(database, "PRAGMA main.user_version")
        when (version) {
            DELIVERY_JOIN_PENDING_SCHEMA_VERSION -> validateDeliveryJoinPending(database)
            HISTORICAL_ACK_OBSERVATION_SCHEMA_VERSION -> validateHistoricalAckObservation(database)
            else -> fail()
        }
        version
    }

    private fun validateInternal(
        database: SQLiteDatabase,
        version: Int = SCHEMA_VERSION,
        expectedObjects: Map<String, ExpectedObject> = EXPECTED_OBJECTS,
    ) {

        requireCallerGuarantees(database)
        if (pragmaInt(database, "PRAGMA main.user_version") != version) fail()

        val seenObjects = HashSet<String>()
        val seenImplicitIndexes = HashSet<String>()
        var sawAndroidMetadata = false

        for (row in readSchema(database, expectedObjects.size)) {
            when {
                isAndroidMetadata(row) -> {
                    if (row.sql == null || sawAndroidMetadata) fail()
                    sawAndroidMetadata = true
                }

                isAllowedImplicitIndex(row) -> {
                    if (!seenImplicitIndexes.add(row.name)) fail()
                }

                else -> {
                    val key = row.type + ":" + row.name
                    val expected = expectedObjects[key] ?: fail()
                    val sql = row.sql ?: fail()
                    if (row.tableName != expected.tableName ||
                        sql.trim() != expected.sql ||
                        !seenObjects.add(key)
                    ) {
                        fail()
                    }
                }
            }
        }
        if (seenObjects.size != expectedObjects.size ||
            seenImplicitIndexes != EXPECTED_IMPLICIT_INDEXES.keys
        ) fail()
    }

    private fun requireEmptyForCreate(database: SQLiteDatabase) {
        if (pragmaInt(database, "PRAGMA main.user_version") != 0) fail()
        var sawAndroidMetadata = false
        for (row in readSchema(database)) {
            when {
                isAndroidMetadata(row) -> {
                    if (row.sql == null || sawAndroidMetadata) fail()
                    sawAndroidMetadata = true
                }

                else -> fail()
            }
        }
    }

    private fun requireCallerGuarantees(database: SQLiteDatabase) {
        if (!database.inTransaction()) fail()
        if (pragmaInt(database, "PRAGMA foreign_keys") != 1) fail()
        if (pragmaInt(database, "PRAGMA recursive_triggers") != 1) fail()
        if (pragmaInt(database, "PRAGMA ignore_check_constraints") != 0) fail()
        if (pragmaInt(database, "PRAGMA writable_schema") != 0) fail()
        database.rawQuery("PRAGMA database_list", null).use { cursor ->
            val names = HashSet<String>()
            while (cursor.moveToNext()) {
                val name = cursor.getStringAt(1)
                if (name !in setOf("main", "temp") || !names.add(name)) fail()
            }
            if ("main" !in names) fail()
        }
        database.rawQuery("SELECT 1 FROM temp.sqlite_master LIMIT 1", null).use { cursor ->
            if (cursor.moveToFirst()) fail()
        }
    }

    private fun readSchema(database: SQLiteDatabase, expectedCount: Int = EXPECTED_OBJECTS.size): List<SchemaRow> {
        val rows = ArrayList<SchemaRow>()
        val maximumRows = expectedCount + EXPECTED_IMPLICIT_INDEXES.size + 1
        val query = "SELECT CASE WHEN length(type) <= 16 THEN type END, " +
            "CASE WHEN length(CAST(name AS BLOB)) <= 128 THEN name END, " +
            "CASE WHEN length(CAST(tbl_name AS BLOB)) <= 128 THEN tbl_name END, " +
            "CASE WHEN length(CAST(sql AS BLOB)) <= $MAX_SCHEMA_SQL_BYTES THEN sql END " +
            "FROM main.sqlite_master LIMIT ${maximumRows + 1}"
        database.rawQuery(query, null).use { cursor ->
            while (cursor.moveToNext()) {
                if (rows.size >= maximumRows) fail()
                val type = cursor.getStringAt(0)
                val name = cursor.getStringAt(1)
                val tableName = cursor.getStringAt(2)
                val sql = when (cursor.getType(3)) {
                    Cursor.FIELD_TYPE_STRING -> cursor.getString(3) ?: fail()
                    Cursor.FIELD_TYPE_NULL -> null
                    else -> fail()
                }
                rows += SchemaRow(type, name, tableName, sql)
            }
        }
        return rows
    }

    private fun Cursor.getStringAt(index: Int): String {
        if (getType(index) != Cursor.FIELD_TYPE_STRING) fail()
        return getString(index) ?: fail()
    }

    private fun pragmaInt(database: SQLiteDatabase, sql: String): Int =
        database.rawQuery(sql, null).use { cursor ->
            if (!cursor.moveToFirst() || cursor.getType(0) != Cursor.FIELD_TYPE_INTEGER) fail()
            val value = cursor.getInt(0)
            if (cursor.moveToNext()) fail()
            value
        }

    private fun isAndroidMetadata(row: SchemaRow): Boolean =
        row.type == "table" &&
            row.name == ANDROID_METADATA &&
            row.tableName == ANDROID_METADATA

    private fun isAllowedImplicitIndex(row: SchemaRow): Boolean =
        row.type == "index" &&
            row.sql == null &&
            EXPECTED_IMPLICIT_INDEXES[row.name] == row.tableName

    private fun <T> guarded(block: () -> T): T =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: PairStateJournalSchemaException) {
            throw e
        } catch (_: Exception) {
            fail()
        }

    private fun fail(): Nothing = throw PairStateJournalSchemaException()
}
