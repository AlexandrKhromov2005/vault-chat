package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.sqlite.SQLiteDatabase
import java.io.File
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode
import org.robolectric.shadows.ShadowSQLiteConnection

/** Low-level transaction shape only, with opaque synthetic bytes. This is
 * not native authentication, a receipt, or authority. Real concrete live
 * writer and existing-only native/AEAD checks are in the paired fixture. */
@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairHistoricalAckObservationJournalTest {
    @get:Rule val folder = TemporaryFolder()
    private val deployment = "00000000-0000-4000-8000-0000000000d1"
    private val family = "00000000-0000-4000-8000-0000000000f1"
    private val claim = KeyPackageJournal.PairClaim("synthetic-device-scope","12".repeat(32),"34".repeat(32),7L,"56".repeat(32))
    private val binding = PairDeliveryJoinBinding("78".repeat(32),"9a".repeat(32),3L)
    private val opaqueState = ByteArray(64){1}
    private val opaqueHistory = ByteArray(140){2}

    private fun durable(block: () -> Unit) {
        ShadowSQLiteConnection.setDefaultJournalMode("DELETE")
        ShadowSQLiteConnection.setDefaultSyncMode("FULL")
        try { block() } finally { ShadowSQLiteConnection.setDefaultJournalMode("MEMORY"); ShadowSQLiteConnection.setDefaultSyncMode("OFF") }
    }

    private fun install(file: File) =
        PairStateDeliveryJournal.installFresh(file,claim,binding,claim.ref,1uL,1uL,opaqueState,{})
    private fun digest(file: File): String {
        val bytes=file.readBytes()
        return try { DeviceIdentityCrypto.sha256Hex(bytes) } finally { bytes.fill(0) }
    }
    private fun raw(file: File, block:(SQLiteDatabase)->Unit) =
        SQLiteDatabase.openDatabase(file.path,null,SQLiteDatabase.OPEN_READWRITE).use { db ->
            db.setForeignKeyConstraintsEnabled(true);db.execSQL("PRAGMA recursive_triggers = ON")
            db.beginTransaction()
            try { block(db);db.setTransactionSuccessful() } finally { db.endTransaction() }
        }

    @Test fun exactMigrationRollbackAndImmutableExistingObservation() = durable {
        val file=File(folder.newFolder(),"pair.sqlite")
        install(file)
        val old=digest(file)
        // Fault after actual inserted row/readback before commit leaves v3.
        assertThrows(IllegalStateException::class.java) {
            PairStateDeliveryJournal.storeHistoricalObservation(file,claim,deployment,family,{},
                prepare={ opaqueHistory.copyOf() },verify={ _, stored -> assertArrayEquals(opaqueHistory,stored);error("synthetic precommit failure") })
        }
        assertEquals(old,digest(file))
        PairStateDeliveryJournal.readExisting(file,claim) { assertArrayEquals(opaqueState,it.sealed) }
        PairStateDeliveryJournal.storeHistoricalObservation(file,claim,deployment,family,{},
            prepare={ assertEquals(binding,it.binding);opaqueHistory.copyOf() },verify={ _, stored -> assertArrayEquals(opaqueHistory,stored) })
        assertThrows(PairStateJournalSchemaException::class.java) { PairStateDeliveryJournal.readExisting(file,claim) {} }
        PairStateDeliveryJournal.readHistoricalPending(file,claim,deployment,family,{}) { pending, stored ->
            assertArrayEquals(opaqueState,pending.sealed);assertArrayEquals(opaqueHistory,requireNotNull(stored))
        }
        val observed=digest(file)
        PairStateDeliveryJournal.storeHistoricalObservation(file,claim,deployment,family,{},
            prepare={ error("existing observation cannot reseal") },verify={ _, stored -> assertArrayEquals(opaqueHistory,stored) })
        assertEquals(observed,digest(file))
        assertThrows(IllegalStateException::class.java) {
            PairStateDeliveryJournal.storeHistoricalObservation(file,claim,deployment,family,{},
                prepare={ error("existing observation cannot reseal") },verify={ _,_ -> error("synthetic divergent semantic receipt") })
        }
        assertEquals(observed,digest(file))
        raw(file) { db ->
            PairStateJournalSchema.validateHistoricalAckObservation(db)
            for(sql in listOf("UPDATE pair_ack_observation SET sealed=sealed","DELETE FROM pair_ack_observation",
                "INSERT OR REPLACE INTO pair_ack_observation SELECT * FROM pair_ack_observation","UPDATE pair_state SET phase='active'"))
                assertTrue(runCatching { db.execSQL(sql) }.isFailure)
        }
        assertEquals(observed,digest(file))
        assertThrows(PairStateJournalRowsException::class.java) {
            PairStateDeliveryJournal.readHistoricalPending(file,claim,deployment,"00000000-0000-4000-8000-0000000000e1",{}) { _,_ -> error("foreign family") }
        }
        assertEquals(observed,digest(file))
    }

    @Test fun legacyAndMissingV4ObservationNeverRepaired() = durable {
        val legacy=File(folder.newFolder(),"legacy.sqlite")
        SQLiteDatabase.openOrCreateDatabase(legacy,null).close()
        raw(legacy) { PairStateJournalSchema.createJoinPending(it) }
        val old=digest(legacy)
        assertThrows(PairStateJournalSchemaException::class.java) {
            PairStateDeliveryJournal.storeHistoricalObservation(legacy,claim,deployment,family,{},
                prepare={error("legacy cannot seal")},verify={_,_->error("legacy cannot verify")})
        }
        assertEquals(old,digest(legacy))
        val file=File(folder.newFolder(),"pair.sqlite")
        install(file)
        PairStateDeliveryJournal.storeHistoricalObservation(file,claim,deployment,family,{},
            prepare={opaqueHistory.copyOf()},verify={_,stored->assertArrayEquals(opaqueHistory,stored)})
        // Synthetic privileged damage: restore exact trigger SQL but remove
        // the row. Exact schema alone is never sufficient and no repair occurs.
        raw(file) { db ->
            val trigger=db.rawQuery("SELECT sql FROM sqlite_master WHERE name='pair_ack_observation_no_delete'",null).use { c->require(c.moveToFirst());c.getString(0) }
            db.execSQL("DROP TRIGGER pair_ack_observation_no_delete")
            db.execSQL("DELETE FROM pair_ack_observation")
            db.execSQL(trigger)
            PairStateJournalSchema.validateHistoricalAckObservation(db)
        }
        val damaged=digest(file)
        assertThrows(PairStateJournalRowsException::class.java) {
            PairStateDeliveryJournal.readHistoricalPending(file,claim,deployment,family,{}) { _,_->error("missing observation") }
        }
        assertThrows(PairStateJournalRowsException::class.java) {
            PairStateDeliveryJournal.storeHistoricalObservation(file,claim,deployment,family,{},
                prepare={error("missing v4 cannot reseal")},verify={_,_->error("missing v4 cannot verify")})
        }
        assertEquals(damaged,digest(file))
    }
}
