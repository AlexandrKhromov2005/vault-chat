package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.sqlite.SQLiteDatabase
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import java.io.File
import java.nio.ByteBuffer
import java.time.Instant
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode
import org.robolectric.shadows.ShadowSQLiteConnection
import uniffi.vault_e2ee.KeyPackageSigner
import uniffi.vault_e2ee.PairJournalOwnerCandidate
import uniffi.vault_e2ee.PairSessionSigner
import uniffi.vault_e2ee.issueSealedKeyPackage
import uniffi.vault_e2ee.prepareRoomBoundPairJournalOwner

/** Actual synthetic native owner state and real SQLite transaction tests.
 * No server TAKE/PUBLISH, identity enrollment, current authority or admission.
 * Separate concrete registered signer invocation is already tested. */
@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairStateOwnerPendingJournalTest {
    @get:Rule val folder = TemporaryFolder()
    private val server = "https://vault.example"
    private val owner = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val ownerDevice = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01"
    private val peer = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val peerDevice = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01"
    private val room = "00000000-0000-4000-8000-0000000000a1"
    private val group = "00000000-0000-4000-8000-0000000000b1"
    private val deployment = "00000000-0000-4000-8000-0000000000d1"
    private val family = "00000000-0000-4000-8000-0000000000f1"
    private val clock = { Instant.now().let { it.epochSecond * 1_000_000L + it.nano / 1_000 } }

    private fun durable(block: suspend () -> Unit): Unit = runBlocking {
        ShadowSQLiteConnection.setDefaultJournalMode("DELETE")
        ShadowSQLiteConnection.setDefaultSyncMode("FULL")
        try { block() } finally {
            ShadowSQLiteConnection.setDefaultJournalMode("MEMORY")
            ShadowSQLiteConnection.setDefaultSyncMode("OFF")
        }
    }

    private fun accepted(user: String, device: String, version: ULong, seed: ByteArray) = DeviceTrustAccepted(
        """{"user_id":"$user","version":$version,"entries":[{"device_id":"$device","public_key":"${DeviceIdentityCrypto.derivePublicKey(seed).toHexString()}","revoked":false}],"challenge_tombstones":[]}""",
        version,
    )

    private class Fixture(
        val store: PairStateWrappingKeyStore,
        val cipher: SyntheticHistoricalReceiptCipher,
        val context: OwnerPendingContext,
        val own: DeviceTrustAccepted,
        val peer: DeviceTrustAccepted,
        val wire: ByteArray,
        val ownerSeed: ByteArray,
    ) {
        fun wipe() { wire.fill(0); ownerSeed.fill(0) }

        /** In synthetic test only, called exactly once after reserveFresh. */
        fun create(key: ByteArray): PairJournalOwnerCandidate {
            val scope = context.nativeBaseScope(store)
            try {
                return prepareRoomBoundPairJournalOwner(own.stateJson, peer.stateJson, context.nativeDelivery(),
                    wire, key, scope, object : PairSessionSigner {
                        override fun sign(payload: ByteArray): ByteArray? {
                            if (!isValidMlsPairCreateSignContent(payload)) return null
                            return DeviceIdentityCrypto.signTrustPayload(payload, ownerSeed)
                        }
                    })
            } finally { scope.fill(0) }
        }
    }

    private fun fixture(): Fixture {
        val ownSeed = ByteArray(32) { 11 }
        val peerSeed = ByteArray(32) { 12 }
        val own = accepted(owner, ownerDevice, 3uL, ownSeed)
        val other = accepted(peer, peerDevice, 7uL, peerSeed)
        val kpKey = ByteArray(32) { 13 }
        val kpScope = ByteArray(32) { 14 }
        val kp = try {
            issueSealedKeyPackage(other.stateJson, peer, peerDevice, kpScope, kpKey, object : KeyPackageSigner {
                override fun sign(payload: ByteArray): ByteArray? {
                    if (!isValidMlsSignContent(payload)) return null
                    return DeviceIdentityCrypto.signTrustPayload(payload, peerSeed)
                }
            })
        } finally { kpKey.fill(0); kpScope.fill(0); peerSeed.fill(0) }
        val now = clock()
        val scope = PairDeliveryManifestScope("ab".repeat(32), room, group, owner, ownerDevice, peer, peerDevice,
            3L, 7L, kp.reference, DeviceIdentityCrypto.sha256Hex(kp.wire))
        val cipher = SyntheticHistoricalReceiptCipher()
        val store = PairStateWrappingKeyStore(folder.newFolder(), folder.newFolder(), server,
            owner, ownerDevice, peer, peerDevice, room, group, cipher)
        kp.sealed.fill(0)
        return Fixture(store, cipher, OwnerPendingContext(server, scope, deployment, family, now, now + 300_000_000L),
            own, other, kp.wire, ownSeed)
    }

    private fun PairJournalOwnerCandidate.wipe() {
        sealed.fill(0); commit.fill(0); welcome.fill(0); ratchetTree.fill(0)
    }

    private fun digest(file: File): String {
        val bytes = file.readBytes()
        return try { DeviceIdentityCrypto.sha256Hex(bytes) } finally { bytes.fill(0) }
    }

    private fun raw(file: File, action: (SQLiteDatabase) -> Unit) =
        PairStateDeliveryJournal.openExisting(file).use { db ->
            db.beginTransaction()
            try { action(db); db.setTransactionSuccessful() } finally { db.endTransaction() }
        }

    private fun publishChallenge(context: OwnerPendingContext, manifest: String): PairDeliveryPublishChallenge {
        val scope = context.scope
        fun uuid(value: String) = value.replace("-", "").hexToByteArray()
        val intent = "vault-chat/mls-pair-device-intent/v1".encodeToByteArray() + byteArrayOf(0, 2, 1) +
            uuid(context.deployment) + uuid(context.family) + uuid(scope.roomId) + uuid(scope.groupId) +
            uuid(scope.ownerUserId) + uuid(scope.ownerDeviceId) + uuid(scope.recipientUserId) + uuid(scope.recipientDeviceId) +
            ByteBuffer.allocate(16).putLong(scope.ownerTrust).putLong(scope.recipientTrust).array() +
            scope.binding.hexToByteArray() + scope.reference.hexToByteArray() + manifest.hexToByteArray()
        return PairDeliveryPublishChallenge(context.deployment, context.family, scope.roomId, scope.ownerUserId,
            scope.recipientUserId, DeviceIdentityCrypto.sha256Hex(intent), "ab".repeat(32), clock() + 30_000_000L)
    }

    @Test fun authenticatedPersistedOwnerProjectsOnlyExactFreshPublishTranscript() = durable {
        val f = fixture()
        try {
            val lock = PairStateOwnerLock(f.store)
            val file = f.store.journalDatabaseFile
            val (pending, stable) = lock.withJournalKeys { key, _, _ ->
                val reserved = PairStateOwnerJournal.reserveFresh(f.store, f.context, {}, clock)
                val candidate = f.create(key)
                try {
                    PairStateOwnerJournal.installReserved(reserved, f.store, f.context, f.own, f.peer, key,
                        candidate, {}, clock) to PairDeliveryManifest.statement(f.context.scope, candidate.commit,
                        candidate.welcome, candidate.ratchetTree)
                } finally { candidate.wipe() }
            }
            val before = digest(file)
            val challenge = publishChallenge(f.context, pending.manifestDigest)
            val origin = ServerAddress.parse(server, false)
            try {
                lock.withExistingJournalKeys { key, _, _ ->
                    fun project(
                        c: OwnerPendingContext = f.context,
                        expected: OwnerPublishPending = pending,
                        proof: PairDeliveryPublishChallenge = challenge,
                        o: ServerAddress = origin,
                        d: String = deployment,
                        familyId: String = family,
                    ) = PairStateOwnerJournal.prepareExistingPublishTranscript(f.store, c, f.own, f.peer,
                        expected, o, d, familyId, proof, key, {}, clock)
                    val projection = project()
                    assertEquals(pending, projection.pending)
                    assertEquals(pending.manifestDigest, projection.transcript.manifestDigest)
                    assertEquals(f.context.scope, projection.transcript.scope)
                    assertEquals(f.context.expiresAtMicros, projection.transcript.boundExpiresAtMicros)
                    assertArrayEquals(stable, projection.transcript.stableStatement())
                    assertEquals(challenge, projection.transcript.challenge)
                    for (invalid in listOf(
                        challenge.copy(deploymentId = family),
                        challenge.copy(familyId = deployment),
                        challenge.copy(roomId = group),
                        challenge.copy(intentDigest = "cd".repeat(32)),
                        challenge.copy(expiresAtMicros = clock()),
                    )) assertThrows(TrustedPairInitiationException::class.java) { project(proof = invalid) }
                    assertThrows(PairStateJournalRowsException::class.java) {
                        project(expected = pending.copy(sealedDigest = "aa".repeat(32)))
                    }
                    assertThrows(PairStateJournalRowsException::class.java) {
                        project(expected = pending.copy(manifestDigest = "aa".repeat(32)))
                    }
                    assertThrows(PairStateJournalRowsException::class.java) {
                        project(c = f.context.copy(scope = f.context.scope.copy(binding = "cc".repeat(32))))
                    }
                    assertThrows(PairStateJournalRowsException::class.java) {
                        project(o = ServerAddress.parse("https://other.example", false))
                    }
                    assertThrows(PairStateJournalRowsException::class.java) { project(d = family) }
                    assertThrows(PairStateJournalRowsException::class.java) { project(familyId = deployment) }
                    raw(file) { db ->
                        PairStateJournalSchema.validateOwnerPublishPending(db)
                        for (table in listOf("inbox", "outbox")) {
                            db.rawQuery("SELECT 1 FROM main.$table LIMIT 1", null).use { assertFalse(it.moveToFirst()) }
                        }
                    }
                }
                assertEquals(before, digest(file))
                assertEquals(3, f.cipher.ordinaryEncryptCalls)
                f.cipher.destroyKey()
                try {
                    lock.withExistingJournalKeys { key, _, _ ->
                        PairStateOwnerJournal.prepareExistingPublishTranscript(f.store, f.context, f.own, f.peer,
                            pending, origin, deployment, family, challenge, key, {}, clock)
                    }
                    fail("missing alias allowed publication projection")
                } catch (_: PairStateOwnerLockException) { }
                assertFalse(f.cipher.hasKey)
                assertEquals(before, digest(file))
                assertEquals(3, f.cipher.ordinaryEncryptCalls)
            } finally { stable.fill(0) }
        } finally { f.wipe() }
    }

    @Test fun exactNativeOwnerPendingInstallExistingReopenAndImmutableArtifacts() = durable {
        val f = fixture()
        try {
            val lock = PairStateOwnerLock(f.store)
            val file = f.store.journalDatabaseFile
            val pending = lock.withJournalKeys { key, _, _ ->
                val reserved = PairStateOwnerJournal.reserveFresh(f.store, f.context, {}, clock)
                assertTrue(file.exists())
                val candidate = f.create(key)
                try {
                    val installed = PairStateOwnerJournal.installReserved(
                        reserved, f.store, f.context, f.own, f.peer, key, candidate, {}, clock)
                    assertEquals(candidate.manifestDigest, installed.manifestDigest)
                    assertEquals(DeviceIdentityCrypto.sha256Hex(candidate.sealed), installed.sealedDigest)
                    assertThrows(PairStateJournalRowsException::class.java) {
                        PairStateOwnerJournal.installReserved(reserved, f.store, f.context, f.own, f.peer, key, candidate, {}, clock)
                    }
                    installed
                } finally { candidate.wipe() }
            }
            val before = digest(file)
            lock.withExistingJournalKeys { key, _, _ ->
                fun read(c: OwnerPendingContext = f.context, manifest: String = pending.manifestDigest,
                    ownTrust: DeviceTrustAccepted = f.own, k: ByteArray = key) =
                    PairStateOwnerJournal.readExisting(f.store, c, ownTrust, f.peer, manifest, k, {}, clock)
                assertEquals(pending, read())
                assertEquals(pending, read())
                for (c in listOf(
                    f.context.copy(family = deployment),
                    f.context.copy(deployment = family),
                    f.context.copy(boundAtMicros = f.context.boundAtMicros - 1),
                    f.context.copy(expiresAtMicros = f.context.expiresAtMicros - 1),
                    f.context.copy(scope = f.context.scope.copy(binding = "cc".repeat(32))),
                    f.context.copy(scope = f.context.scope.copy(reference = "cc".repeat(32))),
                )) assertThrows(PairStateJournalRowsException::class.java) { read(c = c) }
                assertThrows(PairStateJournalRowsException::class.java) { read(manifest = "cd".repeat(32)) }
                assertThrows(PairStateJournalRowsException::class.java) { read(ownTrust = f.own.copy(version = 4uL)) }
                assertThrows(PairStateJournalRowsException::class.java) { read(k = ByteArray(32) { 99 }) }
                assertThrows(PairStateJournalRowsException::class.java) { PairStateOwnerJournal.reserveFresh(f.store, f.context, {}, clock) }
                raw(file) { db ->
                    PairStateJournalSchema.validateOwnerPublishPending(db)
                    assertThrows(PairStateJournalSchemaException::class.java) {
                        PairStateJournalSchema.validateHistoricalAckObservation(db)
                    }
                    for (sql in listOf(
                        "UPDATE pair_state SET phase='active'",
                        "UPDATE pair_state SET commit_wire=commit_wire",
                        "DELETE FROM pair_state",
                        "INSERT OR REPLACE INTO pair_state SELECT * FROM pair_state",
                        "INSERT INTO outbox VALUES (1,'00000000-0000-4000-8000-000000000001',1,'${pending.sealedDigest}','${pending.sealedDigest}',x'01')",
                        "INSERT INTO inbox VALUES (1,'00000000-0000-4000-8000-000000000002',1,'${pending.sealedDigest}','${pending.sealedDigest}',x'01')",
                    )) assertTrue(runCatching { db.execSQL(sql) }.isFailure)
                    for (table in listOf("inbox", "outbox")) {
                        db.rawQuery("SELECT 1 FROM main.$table LIMIT 1", null).use { assertFalse(it.moveToFirst()) }
                    }
                }
            }
            assertEquals(before, digest(file))
            assertEquals(3, f.cipher.ordinaryEncryptCalls)
            f.cipher.destroyKey()
            try {
                lock.withExistingJournalKeys { _, _, _ -> fail("missing alias loaded") }
                fail("missing alias recreated")
            } catch (_: PairStateOwnerLockException) { }
            assertFalse(f.cipher.hasKey)
            assertEquals(3, f.cipher.ordinaryEncryptCalls)
            assertEquals(before, digest(file))
        } finally { f.wipe() }
    }

    @Test fun precommitRollbackBurnsReservationAndNeverCreatesAnotherCandidate() = durable {
        val f = fixture()
        try {
            val lock = PairStateOwnerLock(f.store)
            val file = f.store.journalDatabaseFile
            lock.withJournalKeys { key, _, _ ->
                val reserved = PairStateOwnerJournal.reserveFresh(f.store, f.context, {}, clock)
                val candidate = f.create(key)
                try {
                    var gates = 0
                    assertThrows(DeviceIdentityUnauthenticatedException::class.java) {
                        PairStateOwnerJournal.installReserved(reserved, f.store, f.context, f.own, f.peer, key, candidate,
                            { if (++gates == 2) throw DeviceIdentityUnauthenticatedException() }, clock)
                    }
                    assertEquals(2, gates) // after exact native readback, before SQLite commit
                    assertTrue(file.exists())
                    assertFalse(File(file.path + "-journal").exists())
                    raw(file) { db ->
                        db.rawQuery("PRAGMA main.user_version", null).use { assertTrue(it.moveToFirst()); assertEquals(0, it.getInt(0)) }
                        db.rawQuery("SELECT 1 FROM main.sqlite_master WHERE name='pair_state'", null).use { assertFalse(it.moveToFirst()) }
                    }
                    assertThrows(PairStateJournalRowsException::class.java) { PairStateOwnerJournal.reserveFresh(f.store, f.context, {}, clock) }
                    assertThrows(PairStateJournalRowsException::class.java) {
                        PairStateOwnerJournal.installReserved(reserved, f.store, f.context, f.own, f.peer, key, candidate, {}, clock)
                    }
                } finally { candidate.wipe() }
            }
            assertTrue(file.exists())
            lock.withExistingJournalKeys { key, _, _ ->
                assertThrows(PairStateJournalSchemaException::class.java) {
                    PairStateOwnerJournal.readExisting(f.store, f.context, f.own, f.peer, "ab".repeat(32), key, {}, clock)
                }
            }
        } finally { f.wipe() }
    }

    @Test fun uncertainPostcommitReopensExactPendingAndDeniesUnexpectedSidecar() = durable {
        val f = fixture()
        try {
            val lock = PairStateOwnerLock(f.store)
            val file = f.store.journalDatabaseFile
            val expected = lock.withJournalKeys { key, _, _ ->
                val reserved = PairStateOwnerJournal.reserveFresh(f.store, f.context, {}, clock)
                val candidate = f.create(key)
                try {
                    val known = OwnerPublishPending(candidate.manifestDigest, DeviceIdentityCrypto.sha256Hex(candidate.sealed))
                    var gates = 0
                    assertThrows(DeviceIdentityUnauthenticatedException::class.java) {
                        PairStateOwnerJournal.installReserved(reserved, f.store, f.context, f.own, f.peer, key, candidate,
                            { if (++gates == 3) throw DeviceIdentityUnauthenticatedException() }, clock)
                    }
                    assertEquals(3, gates) // commit occurred, caller received no result
                    known
                } finally { candidate.wipe() }
            }
            val before = digest(file)
            lock.withExistingJournalKeys { key, _, _ ->
                assertEquals(expected, PairStateOwnerJournal.readExisting(f.store, f.context, f.own, f.peer,
                    expected.manifestDigest, key, {}, clock))
                assertThrows(PairStateJournalRowsException::class.java) { PairStateOwnerJournal.reserveFresh(f.store, f.context, {}, clock) }
                val sidecar = File(file.path + "-journal")
                assertTrue(sidecar.createNewFile())
                try {
                    assertThrows(PairStateJournalRowsException::class.java) {
                        PairStateOwnerJournal.readExisting(f.store, f.context, f.own, f.peer, expected.manifestDigest, key, {}, clock)
                    }
                    assertTrue(sidecar.exists())
                } finally { assertTrue(sidecar.delete()) } // only test fixture's own synthetic sidecar
            }
            assertEquals(before, digest(file))
            // Synthetic offline tampering while restoring exact DDL must
            // still fail native/manifest readback; never repair or rewrite.
            fun tamper(sql: String) = raw(file) { db ->
                val trigger = db.rawQuery(
                    "SELECT sql FROM main.sqlite_master WHERE type='trigger' AND name='pair_state_owner_pending_no_update'", null,
                ).use { cursor -> assertTrue(cursor.moveToFirst()); cursor.getString(0) }
                db.execSQL("DROP TRIGGER pair_state_owner_pending_no_update")
                db.execSQL(sql)
                db.execSQL(trigger)
                PairStateJournalSchema.validateOwnerPublishPending(db)
            }
            // Even when the caller's expected projection now matches tampered
            // SQLite times exactly, the prior native AAD must reject it.
            tamper("UPDATE pair_state SET bound_at=bound_at-1")
            val wrongTime = digest(file)
            lock.withExistingJournalKeys { key, _, _ ->
                assertThrows(PairStateJournalRowsException::class.java) {
                    PairStateOwnerJournal.readExisting(f.store, f.context.copy(boundAtMicros = f.context.boundAtMicros - 1),
                        f.own, f.peer, expected.manifestDigest, key, {}, clock)
                }
            }
            assertEquals(wrongTime, digest(file))
            tamper("UPDATE pair_state SET bound_at=bound_at+1, commit_wire=x'01'")
            val damaged = digest(file)
            lock.withExistingJournalKeys { key, _, _ ->
                assertThrows(PairStateJournalRowsException::class.java) {
                    PairStateOwnerJournal.readExisting(f.store, f.context, f.own, f.peer,
                        expected.manifestDigest, key, {}, clock)
                }
            }
            assertEquals(damaged, digest(file))
            val challenge = publishChallenge(f.context, expected.manifestDigest)
            lock.withExistingJournalKeys { key, _, _ ->
                assertThrows(PairStateJournalRowsException::class.java) {
                    PairStateOwnerJournal.prepareExistingPublishTranscript(f.store, f.context, f.own, f.peer,
                        expected, ServerAddress.parse(server, false), deployment, family, challenge, key, {}, clock)
                }
            }
            assertEquals(damaged, digest(file))
        } finally { f.wipe() }
    }
}
