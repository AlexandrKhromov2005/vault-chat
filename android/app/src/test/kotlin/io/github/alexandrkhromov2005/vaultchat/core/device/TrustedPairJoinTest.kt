package io.github.alexandrkhromov2005.vaultchat.core.device

import android.database.sqlite.SQLiteDatabase
import io.github.alexandrkhromov2005.vaultchat.core.net.*
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.io.File
import java.nio.file.Files
import java.nio.ByteBuffer
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode
import org.robolectric.shadows.ShadowSQLiteConnection
import uniffi.vault_e2ee.prepareRoomBoundPairJournalJoin

@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class TrustedPairJoinTest {
    private val dir = Files.createTempDirectory("vault-mls-pair-join").toFile()
    private val vector = Json.parseToJsonElement(
        File(requireNotNull(System.getProperty("vault.trust.vector"))).readText(),
    ).jsonObject

    private fun JsonObject.text(name: String) = getValue(name).jsonPrimitive.content
    private fun JsonObject.optionalText(name: String): String? =
        (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private val account = vector.text("user_id")
    private val device = vector.text("old_device_id")
    private val peerAccount = account.dropLast(1) + if (account.last() == 'a') 'b' else 'a'
    private val entry = vector.getValue("add_list").jsonObject.getValue("entries").jsonArray.first().jsonObject
    private val peerSeed = vector.optionalText("new_signing_key")
        ?.takeIf { vector.optionalText("new_public_key") != null }
        ?: vector.text("old_signing_key")
    private val peerPublicKey = vector.optionalText("new_public_key")
        ?.takeIf { vector.optionalText("new_signing_key") != null }
        ?: entry.text("public_key")
    private val peerDevice = vector.optionalText("new_device_id") ?: "00000000-0000-4000-8000-0000000000b1"

    private val server = "https://vault.example"
    private val session = SessionState.SignedIn(ServerAddress.parse(server, false), account, "alice")
    private val groupId = "00000000-0000-4000-8000-0000000000aa"
    private val wrongGroupId = "00000000-0000-4000-8000-0000000000bb"
    private val aad = "pair/aad".toByteArray(Charsets.UTF_8)
    private val wrongAad = "wrong/aad".toByteArray(Charsets.UTF_8)

    private val identityCipher = SyntheticJceCipher()
    private val peerIdentityCipher = SyntheticJceCipher()
    private val trustCipher = SyntheticJceCipher()
    private val peerTrustCipher = SyntheticJceCipher()
    private val wrappingCipher = SyntheticJceCipher()
    private var signedIn = true
    private val checkSession: () -> Unit = {
        if (!signedIn) throw DeviceIdentityUnauthenticatedException()
    }

    private fun state(version: Int = 1, revoked: Boolean = false): String =
        """{"user_id":"$account","version":$version,"entries":[${JsonObject(entry + ("revoked" to JsonPrimitive(revoked)))}],"challenge_tombstones":[]}"""

    private fun peerEntry(revoked: Boolean): JsonObject = JsonObject(
        entry + mapOf(
            "device_id" to JsonPrimitive(peerDevice),
            "public_key" to JsonPrimitive(peerPublicKey),
            "revoked" to JsonPrimitive(revoked),
        ),
    )

    private fun peerState(version: Int = 1, revoked: Boolean = false): String =
        """{"user_id":"$peerAccount","version":$version,"entries":[${peerEntry(revoked)}],"challenge_tombstones":[]}"""

    private fun identity() = EncryptedFileDeviceIdentityStore(
        File(dir, "identity"), server, account, identityCipher,
        random = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                vector.text("old_signing_key").hexToByteArray().copyInto(bytes)
            }
        },
        newDeviceId = { device },
    )

    private fun peerIdentity() = EncryptedFileDeviceIdentityStore(
        File(dir, "peer-identity"), server, peerAccount, peerIdentityCipher,
        random = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                peerSeed.hexToByteArray().copyInto(bytes)
            }
        },
        newDeviceId = { peerDevice },
    )

    private fun trustStore() = TrustStore(
        File(dir, "trust"), server, account, account, trustCipher, checkSession,
    )

    private fun peerTrustStore() = TrustStore(
        File(dir, "peer-trust"), server, account, peerAccount, peerTrustCipher, checkSession,
    )

    private fun trustApi() = object : DeviceTrustApi {
        override fun isCurrentSession(session: SessionState.SignedIn) =
            signedIn && session === this@TrustedPairJoinTest.session

        override suspend fun get(session: SessionState.SignedIn, userId: String): DeviceTrustDto =
            error("unexpected network")

        override suspend fun publish(
            session: SessionState.SignedIn,
            request: DeviceTrustPublishRequest,
        ): DeviceTrustDto = error("unexpected network")
    }

    private fun trust() = DeviceTrustManager(
        trustStore(), trustApi(), NativeTrust, IdentityTrustSigner(identity()), server, account,
    )

    private fun peerTrust() = DeviceTrustManager(
        peerTrustStore(), trustApi(), NativeTrust, IdentityTrustSigner(identity()), server, account, peerAccount,
    )

    private fun journal(deviceId: String = device) = KeyPackageJournal(
        File(dir, "journal"), KeyPackageJournalStorage.scopeId(server, account, deviceId), checkSession, Dispatchers.IO,
    )

    private fun wrapper(deviceId: String = device, db: File = journal(deviceId).databaseFile) =
        KeyPackageWrappingKeyStore(
            File(dir, "wrapping"), KeyPackageJournalStorage.scopeId(server, account, deviceId),
            db, wrappingCipher, checkSession,
        )

    private fun issuanceManager() = KeyPackageIssuanceManager(
        server, account, account, session, identity(), trust(),
        { id -> journal(id) }, { id, db -> wrapper(id, db) }, checkSession,
    )

    private fun joinManager() = TrustedPairJoinManager(
        server, account, peerAccount, session, identity(), trust(), peerTrust(),
        { id -> journal(id) }, { id, db -> wrapper(id, db) }, checkSession,
    )

    private suspend fun createPeerSession(
        wire: ByteArray,
        ownState: String,
        peerState: String,
        expectedGroupId: String = groupId,
    ) = peerIdentity().createMlsPair(
        identity = peerIdentity().load() ?: error("missing peer identity"),
        selfStateJson = peerState,
        peerStateJson = ownState,
        peerUserId = account,
        peerDeviceId = device,
        groupId = expectedGroupId,
        peerKeyPackage = wire,
        checkSession = checkSession,
    )

    private suspend fun peerSend(
        peerSession: uniffi.vault_e2ee.PairSession,
        peerState: String,
        ownState: String,
        plaintext: ByteArray,
    ): ByteArray = peerIdentity().sendMlsPair(
        identity = peerIdentity().load() ?: error("missing peer identity"),
        session = peerSession,
        selfStateJson = peerState,
        peerStateJson = ownState,
        aad = aad,
        plaintext = plaintext,
        checkSession = checkSession,
    )

    private suspend fun expectFailure(block: suspend () -> Unit): Throwable {
        try {
            block()
        } catch (e: AssertionError) {
            throw e
        } catch (e: Throwable) {
            return e
        }
        throw AssertionError("expected rejection")
    }

    private suspend fun setup() {
        val ownStore = identity()
        val local = ownStore.create()
        ownStore.markRegistered(local.deviceId, local.publicKey, "2026-12-18T12:00:00Z")
        trust().bootstrap(session, state())

        val peerStore = peerIdentity()
        val peerLocal = peerStore.create()
        peerStore.markRegistered(peerLocal.deviceId, peerLocal.publicKey, "2026-12-18T12:00:00Z")
        peerTrust().bootstrap(session, peerState())
    }

    @After fun cleanup() {
        dir.deleteRecursively()
    }

    @Test fun realIssuedPackageJoinsPeerPairDecryptsAndRejectsWrongAadAndReplay() = runBlocking {
        setup()
        val issued = issuanceManager().issue()
        val ownState = state()
        val peerState = peerState()
        val created = createPeerSession(issued.wire, ownState, peerState)
        val peerSession = created.session
        var receiver: TrustedPairReceiver? = null
        try {
            val joined = joinManager().join(
                peerDeviceId = peerDevice,
                groupId = groupId,
                ref = issued.ref,
                welcome = created.welcome,
                ratchetTree = created.ratchetTree,
            )
            receiver = joined

            val plaintext = "hello bob from peer".toByteArray(Charsets.UTF_8)
            val ciphertext = peerSend(peerSession, peerState, ownState, plaintext)

            val wrongAadError = expectFailure { joined.decrypt(wrongAad, ciphertext) }
            assertTrue(wrongAadError is TrustedPairJoinException)
            assertArrayEquals(plaintext, joined.decrypt(aad, ciphertext))

            val replayError = expectFailure { joined.decrypt(aad, ciphertext) }
            assertTrue(replayError is TrustedPairJoinException)
            assertNull(journal().readPendingWire(issued.ref, 1))
            val reply = "reply from receiver".encodeToByteArray()
            val encryptedReply = joined.send(aad, reply)
            assertArrayEquals(reply, peerSession.decrypt(peerState, ownState, aad, encryptedReply))
        } finally {
            receiver?.close()
            peerSession.destroy()
        }
    }

    private val recoveryRoom = "00000000-0000-4000-8000-0000000000cc"
    private fun pairStore(room: String = recoveryRoom) = PairStateWrappingKeyStore(
        File(dir, "pair-keys"), File(dir, "pair-journal"), server, account, device,
        peerAccount, peerDevice, room, groupId, wrappingCipher, checkSession,
    )

    // Robolectric 4.17 defaults to MEMORY/OFF for performance, unlike Android
    // rollback-journal defaults. Scope realistic durable connection settings
    // to these integration fixtures only; production still rejects MEMORY.
    private fun withDurableSqliteDefaults(block: suspend () -> Unit): Unit = runBlocking {
        ShadowSQLiteConnection.setDefaultJournalMode("DELETE")
        ShadowSQLiteConnection.setDefaultSyncMode("FULL")
        try {
            block()
        } finally {
            ShadowSQLiteConnection.setDefaultJournalMode("MEMORY")
            ShadowSQLiteConnection.setDefaultSyncMode("OFF")
        }
    }

    @Test fun claimOnlyRestartDoesNotCreatePairJournalOrKeysAndCannotReconsume(): Unit = withDurableSqliteDefaults {
        setup()
        val issued = issuanceManager().issue()
        val store = pairStore()
        val claim = KeyPackageJournal.PairClaim(
            journal().scopeId, issued.ref, DeviceIdentityCrypto.sha256Hex(issued.wire), 1L, store.journalScopeDigest,
        )
        journal().withFreshPairClaim(claim) { _, _ -> Unit }
        assertEquals(claim, journal().readPairClaim(claim.scopeId, claim.pairScopeDigest))
        expectFailure { joinManager().recoverRoomBoundJoinAckIdentity(recoveryRoom, peerDevice, groupId, store) }
        assertFalse(store.journalDatabaseFile.exists())
        assertFalse(File(dir, "pair-keys").exists())
        assertFalse(File(dir, "pair-journal").exists())
        expectFailure { journal().withFreshPairClaim(claim) { _, _ -> throw AssertionError("unexpected reuse") } }
        assertEquals(claim, journal().readPairClaim(claim.scopeId, claim.pairScopeDigest))

        // Deliberately create a structurally valid but unauthenticated local
        // state to show that metadata/claim/ACK hash alone cannot release an ID.
        PairStateOwnerLock(store).withJournalKeys { _, _, _ ->
            SQLiteDatabase.openOrCreateDatabase(store.journalDatabaseFile, null).use { db ->
                db.setForeignKeyConstraintsEnabled(true)
                db.execSQL("PRAGMA recursive_triggers = ON")
                db.beginTransaction()
                try {
                    PairStateJournalSchema.createJoinPending(db)
                    PairStateJournalRows.initializeJoined(db, store.journalScopeDigest, claim, claim.ref, 1uL, 1uL, ByteArray(64))
                    db.setTransactionSuccessful()
                } finally {
                    db.endTransaction()
                }
            }
        }
        expectFailure { joinManager().recoverRoomBoundJoinAckIdentity(recoveryRoom, peerDevice, groupId, pairStore()) }
    }

    @Test fun realSealedJoinRecoveryReturnsStableLocalAckIdentityWithoutReprocessingWelcome(): Unit = withDurableSqliteDefaults {
        setup()
        val issued = issuanceManager().issue()
        val ownState = state()
        val peerState = peerState()
        val store = pairStore()
        val claim = KeyPackageJournal.PairClaim(
            journal().scopeId, issued.ref, DeviceIdentityCrypto.sha256Hex(issued.wire), 1L, store.journalScopeDigest,
        )
        val created = peerIdentity().createRoomBoundMlsPair(
            identity = peerIdentity().load() ?: error("missing identity"),
            selfStateJson = peerState, peerStateJson = ownState, peerUserId = account, peerDeviceId = device,
            groupId = groupId, roomId = recoveryRoom, peerKeyPackage = issued.wire, checkSession = checkSession,
        )
        var expectedAck: String? = null
        try {
            wrapper().withKey { packageKey ->
                journal().withFreshPairClaim(claim) { _, sealed ->
                    PairStateOwnerLock(store).withJournalKeys { stateKey, _, _ ->
                        val scope = PairStateJournalRows.nativeJoinScopeDigest(claim)
                        val candidate = try {
                            prepareRoomBoundPairJournalJoin(
                                ownState, account, device, peerState, peerAccount, peerDevice, groupId, recoveryRoom,
                                sealed, packageKey, deviceIdentityStorageId(server, account).hexToByteArray(),
                                issued.ref, created.welcome, created.ratchetTree, stateKey, scope.hexToByteArray(),
                            )
                        } catch (e: Exception) {
                            throw AssertionError("synthetic native join preparation failed", e)
                        }
                        try {
                            SQLiteDatabase.openOrCreateDatabase(store.journalDatabaseFile, null).use { db ->
                                db.rawQuery("PRAGMA journal_mode = DELETE", null).use { cursor ->
                                    assertTrue(cursor.moveToFirst())
                                    assertEquals("delete", cursor.getString(0))
                                }
                                db.execSQL("PRAGMA synchronous = FULL")
                                db.setForeignKeyConstraintsEnabled(true)
                                db.execSQL("PRAGMA recursive_triggers = ON")
                                db.beginTransaction()
                                try {
                                    PairStateJournalSchema.createJoinPending(db)
                                    PairStateJournalRows.initializeJoined(
                                        db, store.journalScopeDigest, claim, candidate.consumedReference, candidate.generation,
                                        candidate.epoch, candidate.sealed,
                                    )
                                    expectedAck = PairStateJournalRows.readJoinedPending(db, store.journalScopeDigest, claim).acknowledgementId
                                    db.setTransactionSuccessful()
                                } finally {
                                    db.endTransaction()
                                }
                            }
                        } catch (e: Exception) {
                            throw AssertionError("synthetic join-state installation failed", e)
                        }
                    }
                }
            }
        } finally {
            created.session.destroy()
        }
        assertNotNull(expectedAck)
        // Observe the platform's connection-local default in this synthetic
        // fixture, without changing production exception/error disclosure.
        val reopenedMode = SQLiteDatabase.openDatabase(store.journalDatabaseFile.path, null, SQLiteDatabase.OPEN_READWRITE).use { db ->
            db.rawQuery("PRAGMA journal_mode", null).use { cursor ->
                assertTrue(cursor.moveToFirst())
                cursor.getString(0)
            }
        }
        assertEquals("delete", reopenedMode)
        println("synthetic pair journal reopen mode: $reopenedMode")
        repeat(2) {
            val recovered = try {
                joinManager().recoverRoomBoundJoinAckIdentity(recoveryRoom, peerDevice, groupId, pairStore())
            } catch (e: Exception) {
                throw AssertionError("authenticated reopen failed after synthetic install; default journal mode=$reopenedMode", e)
            }
            assertEquals(expectedAck, recovered)
        }
        // A genuine old v2 native sealed join has no delivery provenance;
        // the v3 recovery coordinator must never fabricate it.
        expectFailure { joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()) }
        // Explicitly exercise the production unsafe-mode refusal against the
        // same real, otherwise valid persisted state. Restore DELETE and
        // confirm rejection did not mutate the claim or the state.
        ShadowSQLiteConnection.setDefaultJournalMode("MEMORY")
        try {
            SQLiteDatabase.openDatabase(store.journalDatabaseFile.path, null, SQLiteDatabase.OPEN_READWRITE).use { db ->
                db.rawQuery("PRAGMA journal_mode", null).use { cursor ->
                    assertTrue(cursor.moveToFirst())
                    assertEquals("memory", cursor.getString(0))
                }
            }
            expectFailure { joinManager().recoverRoomBoundJoinAckIdentity(recoveryRoom, peerDevice, groupId, pairStore()) }
        } finally {
            ShadowSQLiteConnection.setDefaultJournalMode("DELETE")
        }
        assertEquals(expectedAck, joinManager().recoverRoomBoundJoinAckIdentity(recoveryRoom, peerDevice, groupId, pairStore()))
        // Wrong room/group cannot even select the protected store; a different
        // canonical room store selects no device-wide claim and stays absent.
        expectFailure { joinManager().recoverRoomBoundJoinAckIdentity(wrongGroupId, peerDevice, groupId, pairStore()) }
        expectFailure { joinManager().recoverRoomBoundJoinAckIdentity(recoveryRoom, peerDevice, wrongGroupId, pairStore()) }
        val wrongRoomStore = pairStore(room = wrongGroupId)
        expectFailure { joinManager().recoverRoomBoundJoinAckIdentity(wrongGroupId, peerDevice, groupId, wrongRoomStore) }
        assertFalse(wrongRoomStore.journalDatabaseFile.exists())
        expectFailure { journal().readPairClaim(claim.scopeId, wrongRoomStore.journalScopeDigest) }
        assertNull(journal().readPendingWire(issued.ref, 1L))
        signedIn = false
        expectFailure { joinManager().recoverRoomBoundJoinAckIdentity(recoveryRoom, peerDevice, groupId, pairStore()) }
        signedIn = true
        // Recovery never generates a missing domain key, even though the
        // SQLite pair state and device claim still exist.
        val keyFiles = File(dir, "pair-keys").listFiles()!!.filter { it.isFile && it.name.matches(Regex("[0-9a-f]{64}")) }
        assertEquals(3, keyFiles.size)
        val missing = keyFiles.first()
        assertTrue(missing.delete())
        expectFailure { joinManager().recoverRoomBoundJoinAckIdentity(recoveryRoom, peerDevice, groupId, pairStore()) }
        assertFalse(missing.exists())
    }

    private fun signDelivery(
        scope: PairDeliveryManifestScope,
        commit: ByteArray,
        welcome: ByteArray,
        tree: ByteArray,
    ): PairDeliveryReadManifest {
        val statement = PairDeliveryManifest.statement(scope, commit, welcome, tree)
        val seed = peerSeed.hexToByteArray()
        try {
            return PairDeliveryReadManifest(
                scope, DeviceIdentityCrypto.sha256Hex(statement), commit, welcome, tree,
                DeviceIdentityCrypto.signMessage(statement, seed),
            )
        } finally {
            seed.fill(0)
        }
    }

    private suspend fun actualDelivery(issued: KeyPackageIssueResult): PairDeliveryReadManifest {
        val created = peerIdentity().createRoomBoundMlsPair(
            identity = peerIdentity().load() ?: error("missing peer identity"),
            selfStateJson = peerState(), peerStateJson = state(), peerUserId = account, peerDeviceId = device,
            groupId = groupId, roomId = recoveryRoom, peerKeyPackage = issued.wire, checkSession = checkSession,
        )
        return try {
            signDelivery(
                PairDeliveryManifestScope(
                    "11".repeat(32), recoveryRoom, groupId, peerAccount, peerDevice, account, device,
                    1L, 1L, issued.ref, DeviceIdentityCrypto.sha256Hex(issued.wire),
                ),
                created.commit, created.welcome, created.ratchetTree,
            )
        } finally {
            created.session.destroy()
        }
    }

    @Test fun realDeliveryJoinInstallsAndReopensExactManifestBeforeAnyAck(): Unit = withDurableSqliteDefaults {
        setup()
        val issued = issuanceManager().issue()
        val input = actualDelivery(issued)
        val store = pairStore()
        val wrongSignature = input.ownerSignature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        expectFailure { joinManager().installDeliveryJoin(input.copy(ownerSignature = wrongSignature), store) }
        assertNotNull(journal().readPendingWire(issued.ref, 1L))
        assertFalse(store.journalDatabaseFile.exists())
        val pending = joinManager().installDeliveryJoin(input, store)
        assertEquals(input.scope.binding, pending.binding.binding)
        assertEquals(input.manifestDigest, pending.binding.manifestDigest)
        assertEquals(1L, pending.binding.ownerTrust)
        assertEquals(issued.ref, pending.consumedReference)
        assertEquals(input.scope.keyPackageWireDigest, pending.keyPackageWireDigest)
        assertEquals(1L, pending.recipientTrust)
        assertTrue(pending.localAckIdentity.matches(Regex("[0-9a-f]{64}")))
        assertNull(journal().readPendingWire(issued.ref, 1L))
        repeat(2) {
            assertEquals(
                pending,
                joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()),
            )
        }
        // v3 independently enforces the real rollback-journal durability
        // policy, not just the previously tested v2 recovery helper.
        ShadowSQLiteConnection.setDefaultJournalMode("MEMORY")
        try {
            expectFailure { joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()) }
        } finally {
            ShadowSQLiteConnection.setDefaultJournalMode("DELETE")
        }
        assertEquals(pending, joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()))
        // Old local v2 identity cannot stand in for delivery-bound v3.
        expectFailure { joinManager().recoverRoomBoundJoinAckIdentity(recoveryRoom, peerDevice, groupId, pairStore()) }
        expectFailure { joinManager().installDeliveryJoin(input, pairStore()) }
        expectFailure { joinManager().recoverDeliveryJoin(wrongGroupId, peerDevice, groupId, pairStore()) }
        val peerStore = peerTrustStore()
        val before = peerStore.load()
        val revoked = DeviceTrustSnapshot(DeviceTrustAccepted(peerState(version = 2, revoked = true), 2uL), null)
        peerStore.compareAndWrite(before, revoked)
        expectFailure { joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()) }
        // Restore only the synthetic test snapshot to isolate existing-key
        // rejection: recovery must not generate a missing wrapping domain.
        peerStore.compareAndWrite(revoked, before)
        val missing = File(dir, "pair-keys").listFiles()!!.first { it.isFile && it.name.matches(Regex("[0-9a-f]{64}")) }
        assertTrue(missing.delete())
        expectFailure { joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()) }
        assertFalse(missing.exists())
    }

    @Test fun signedInvalidWelcomeBurnsClaimAndCannotReprocess(): Unit = withDurableSqliteDefaults {
        setup()
        val issued = issuanceManager().issue()
        val input = actualDelivery(issued)
        val malformed = signDelivery(input.scope, input.commit, byteArrayOf(1, 2, 3), input.ratchetTree)
        val store = pairStore()
        expectFailure { joinManager().installDeliveryJoin(malformed, store) }
        assertNull(journal().readPendingWire(issued.ref, 1L))
        val claim = journal().readPairClaim(journal().scopeId, store.journalScopeDigest)
        assertEquals(issued.ref, claim.ref)
        assertFalse(store.journalDatabaseFile.exists())
        expectFailure { joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()) }
        expectFailure { joinManager().installDeliveryJoin(input, pairStore()) }
        assertFalse(store.journalDatabaseFile.exists())
    }

    @Test fun deliveryMetadataForgeryCannotAuthenticateExistingSealedState(): Unit = withDurableSqliteDefaults {
        setup()
        val issued = issuanceManager().issue()
        val input = actualDelivery(issued)
        val store = pairStore()
        val pending = joinManager().installDeliveryJoin(input, store)
        val claim = journal().readPairClaim(journal().scopeId, store.journalScopeDigest)
        // Synthetic privileged DB tampering: forge all duplicated public
        // metadata/digests and restore exact schema. Sealed native AAD is
        // unchanged, so metadata alone must never release a new ACK identity.
        val changed = pending.binding.copy(manifestDigest = "ab".repeat(32))
        val changedScope = PairStateDeliveryJournal.nativeScope(claim, changed)
        PairStateOwnerLock(store).withLock {
            SQLiteDatabase.openDatabase(store.journalDatabaseFile.path, null, SQLiteDatabase.OPEN_READWRITE).use { db ->
                db.beginTransaction()
                try {
                    val trigger = db.rawQuery(
                        "SELECT sql FROM sqlite_master WHERE name='pair_state_join_pending_no_update'", null,
                    ).use { cursor ->
                        assertTrue(cursor.moveToFirst())
                        cursor.getString(0)
                    }
                    val sealedDigest = db.rawQuery("SELECT sealed_digest FROM pair_state", null).use { cursor ->
                        assertTrue(cursor.moveToFirst())
                        cursor.getString(0)
                    }
                    val forgedAck = DeviceIdentityCrypto.sha256Hex(
                        "vault-chat/e2ee/pair-join-ack-id/v1".encodeToByteArray() + byteArrayOf(0) +
                            changedScope.hexToByteArray() + ByteBuffer.allocate(8).putLong(1L).array() +
                            sealedDigest.hexToByteArray(),
                    )
                    db.execSQL("DROP TRIGGER pair_state_join_pending_no_update")
                    db.execSQL(
                        "UPDATE pair_state SET manifest_digest=?, native_scope_digest=?, ack_id=?",
                        arrayOf(changed.manifestDigest, changedScope, forgedAck),
                    )
                    db.execSQL(trigger)
                    db.setTransactionSuccessful()
                } finally {
                    db.endTransaction()
                }
            }
        }
        expectFailure { joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()) }
        assertNull(journal().readPendingWire(issued.ref, 1L))
    }

    /** Synthetic transport only; never invokes a real Gateway or server. */
    private inner class SyntheticDeliveryAckRemote(
        private val clock: () -> Long,
    ) : PairDeliveryAckRemote {
        override val serverOrigin = server
        override val expectedDeploymentId = "00000000-0000-4000-8000-0000000000d1"
        private val family = "00000000-0000-4000-8000-0000000000f1"
        var issued = 0
        var sent = 0
        var last: PairDeliveryAckChallenge? = null
        val observed = mutableListOf<PairDeliveryAckSubmission>()
        var changeChallenge: (PairDeliveryAckChallenge) -> PairDeliveryAckChallenge = { it }
        var changeReceipt: (PairDeliveryAckReceipt) -> PairDeliveryAckReceipt = { it }
        var beforeGate: suspend () -> Unit = {}
        var omitGate = false

        override suspend fun issueChallengeOnce(
            session: SessionState.SignedIn,
            fields: PairDeliveryAckFields,
        ): PairDeliveryAckChallenge {
            assertSame(this@TrustedPairJoinTest.session, session)
            issued++
            val challenge = PairDeliveryAckChallenge(
                expectedDeploymentId, family, fields.roomId, peerAccount, account,
                PairDeliveryAckTranscript.expectedIntentDigest(fields, peerAccount, account, expectedDeploymentId, family),
                issued.toString(16).padStart(2, '0').repeat(32), clock() + 60_000_000L,
            )
            return changeChallenge(challenge).also { last = it }
        }

        override suspend fun submitOnce(
            session: SessionState.SignedIn,
            submission: PairDeliveryAckSubmission,
            beforeSend: suspend () -> Unit,
        ): PairDeliveryAckReceipt {
            assertSame(this@TrustedPairJoinTest.session, session)
            beforeGate()
            if (!omitGate) beforeSend()
            sent++
            observed += submission
            val tr = PairDeliveryAckTranscript.build(
                submission.fields, peerAccount, account, last ?: error("missing test challenge"), expectedDeploymentId, clock(),
            )
            val localKey = identity().load()!!.publicKey
            assertEquals(last!!.nonce, submission.nonce)
            assertTrue(DeviceIdentityCrypto.verifyMessage(localKey, tr.stableStatement(), submission.recipientSignature.hexToByteArray()))
            assertTrue(DeviceIdentityCrypto.verifyMessage(localKey, tr.outerStatement(), submission.proofSignature.hexToByteArray()))
            return changeReceipt(
                PairDeliveryAckReceipt(
                    submission.fields.binding, submission.fields.manifestDigest,
                    DeviceIdentityCrypto.sha256Hex(tr.stableStatement()), submission.recipientSignature,
                    clock() - 1L, clock() + 10_000_000L,
                ),
            )
        }
    }

    @Test fun deliveryAckSignsOnlyAfterAuthenticatedV3AndReturnsNoUnlock(): Unit = withDurableSqliteDefaults {
        setup()
        val now = 1_700_000_000_000_000L
        val remote = SyntheticDeliveryAckRemote { now }
        val store = pairStore()
        expectFailure {
            joinManager().acknowledgeDelivery(recoveryRoom, peerDevice, groupId, store, remote) { now }
        }
        assertEquals(0, remote.issued)
        assertEquals(0, remote.sent)
        val issued = issuanceManager().issue()
        val input = actualDelivery(issued)
        val pending = joinManager().installDeliveryJoin(input, store)
        fun digest(): String {
            val bytes = store.journalDatabaseFile.readBytes()
            return try { DeviceIdentityCrypto.sha256Hex(bytes) } finally { bytes.fill(0) }
        }
        val originalV3 = digest()

        remote.changeReceipt = { it.copy(ackDigest = "ab".repeat(32)) }
        expectFailure {
            joinManager().acknowledgeDelivery(recoveryRoom, peerDevice, groupId, pairStore(), remote) { now }
        }
        assertEquals(1, remote.sent)
        assertEquals(pending, joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()))
        remote.changeReceipt = { it }
        val receipt = joinManager().acknowledgeDelivery(recoveryRoom, peerDevice, groupId, pairStore(), remote) { now }
        assertEquals(input.scope.binding, receipt.binding)
        assertEquals(input.manifestDigest, receipt.manifestDigest)
        assertEquals(2, remote.sent)
        assertNotEquals(remote.observed[0].nonce, remote.observed[1].nonce)
        assertNotEquals(remote.observed[0].proofSignature, remote.observed[1].proofSignature)
        assertEquals(remote.observed[0].recipientSignature, remote.observed[1].recipientSignature)
        assertEquals(pending, joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()))

        // An adapter that omitted its final actual-send gate cannot release a
        // receipt even if its synthetic bytes are otherwise well-formed.
        remote.omitGate = true
        expectFailure {
            joinManager().acknowledgeDelivery(recoveryRoom, peerDevice, groupId, pairStore(), remote) { now }
        }
        assertEquals(pending, joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()))
        // Generic/mockable receipt success and failures never write history.
        assertEquals(originalV3, digest())
    }

    @Test fun deliveryAckRejectsChallengeContextAndExpiredOrRevokedBeforeSend(): Unit = withDurableSqliteDefaults {
        setup()
        var now = 1_700_000_000_000_000L
        val remote = SyntheticDeliveryAckRemote { now }
        val issued = issuanceManager().issue()
        val input = actualDelivery(issued)
        val pending = joinManager().installDeliveryJoin(input, pairStore())
        suspend fun runAck() {
            joinManager().acknowledgeDelivery(recoveryRoom, peerDevice, groupId, pairStore(), remote) { now }
        }
        val badChallenges: List<(PairDeliveryAckChallenge) -> PairDeliveryAckChallenge> = listOf(
            { it.copy(deploymentId = groupId) }, { it.copy(roomId = groupId) },
            { it.copy(ownerUserId = account) }, { it.copy(recipientUserId = peerAccount) },
            { it.copy(intentDigest = "ab".repeat(32)) }, { it.copy(expiresAtMicros = now) },
        )
        for (change in badChallenges) {
            remote.changeChallenge = change
            expectFailure { runAck() }
        }
        assertEquals(0, remote.sent)
        remote.changeChallenge = { it }
        remote.beforeGate = { now += 60_000_001L }
        expectFailure { runAck() }
        assertEquals(0, remote.sent)
        remote.beforeGate = {}
        val peerStore = peerTrustStore()
        val before = peerStore.load()
        val revoked = DeviceTrustSnapshot(DeviceTrustAccepted(peerState(version = 2, revoked = true), 2uL), null)
        remote.beforeGate = { peerStore.compareAndWrite(before, revoked) }
        expectFailure { runAck() }
        assertEquals(0, remote.sent)
        // Direct synthetic trust restore only for verifying the same durable
        // pending state was not mutated or unlocked by any failed submission.
        peerStore.compareAndWrite(revoked, before)
        assertEquals(pending, joinManager().recoverDeliveryJoin(recoveryRoom, peerDevice, groupId, pairStore()))
    }

    @Test fun duplicateJoinIsRejectedAfterPackageConsumption() = runBlocking {
        setup()
        val issued = issuanceManager().issue()
        val ownState = state()
        val peerState = peerState()
        val created = createPeerSession(issued.wire, ownState, peerState)
        val peerSession = created.session
        var receiver: TrustedPairReceiver? = null
        try {
            val joined = joinManager().join(
                peerDeviceId = peerDevice,
                groupId = groupId,
                ref = issued.ref,
                welcome = created.welcome,
                ratchetTree = created.ratchetTree,
            )
            receiver = joined

            val duplicateError = expectFailure {
                joinManager().join(
                    peerDeviceId = peerDevice,
                    groupId = groupId,
                    ref = issued.ref,
                    welcome = created.welcome,
                    ratchetTree = created.ratchetTree,
                )
            }
            assertTrue(duplicateError is TrustedPairJoinException)

            val plaintext = "still joined after duplicate".toByteArray(Charsets.UTF_8)
            val ciphertext = peerSend(peerSession, peerState, ownState, plaintext)
            assertArrayEquals(plaintext, joined.decrypt(aad, ciphertext))
        } finally {
            receiver?.close()
            peerSession.destroy()
        }
    }

    @Test fun failedWrongGroupJoinBurnsIssuedPackage() = runBlocking {
        setup()
        val issued = issuanceManager().issue()
        val ownState = state()
        val peerState = peerState()
        val created = createPeerSession(issued.wire, ownState, peerState)
        val peerSession = created.session
        try {
            val wrongGroupError = expectFailure {
                joinManager().join(
                    peerDeviceId = peerDevice,
                    groupId = wrongGroupId,
                    ref = issued.ref,
                    welcome = created.welcome,
                    ratchetTree = created.ratchetTree,
                )
            }
            assertTrue(wrongGroupError is TrustedPairJoinException)
            assertNull(journal().readPendingWire(issued.ref, 1))

            val burnedError = expectFailure {
                joinManager().join(
                    peerDeviceId = peerDevice,
                    groupId = groupId,
                    ref = issued.ref,
                    welcome = created.welcome,
                    ratchetTree = created.ratchetTree,
                )
            }
            assertTrue(burnedError is TrustedPairJoinException)
        } finally {
            peerSession.destroy()
        }
    }

    @Test fun changedPeerTrustStopsPlaintextAndClosesReceiver() = runBlocking {
        setup()
        val issued = issuanceManager().issue()
        val ownState = state()
        val peerState = peerState()
        val created = createPeerSession(issued.wire, ownState, peerState)
        val peerSession = created.session
        var receiver: TrustedPairReceiver? = null
        try {
            val joined = joinManager().join(
                peerDeviceId = peerDevice,
                groupId = groupId,
                ref = issued.ref,
                welcome = created.welcome,
                ratchetTree = created.ratchetTree,
            )
            receiver = joined

            val plaintext = "secret before trust change".toByteArray(Charsets.UTF_8)
            val ciphertext = peerSend(peerSession, peerState, ownState, plaintext)

            val peerStore = peerTrustStore()
            val before = peerStore.load()
            val changed = DeviceTrustSnapshot(
                DeviceTrustAccepted(peerState(version = 2, revoked = true), 2uL),
                null,
            )
            peerStore.compareAndWrite(before, changed)

            val trustError = expectFailure { joined.decrypt(aad, ciphertext) }
            assertTrue(trustError is DeviceTrustConflictException)

            peerStore.compareAndWrite(changed, before)
            val closedError = expectFailure { joined.decrypt(aad, ciphertext) }
            assertTrue(closedError is TrustedPairJoinException)
        } finally {
            receiver?.close()
            peerSession.destroy()
        }
    }

    @Test fun lostSessionStopsPlaintextAndClosesReceiver() = runBlocking {
        setup()
        val issued = issuanceManager().issue()
        val ownState = state()
        val peerState = peerState()
        val created = createPeerSession(issued.wire, ownState, peerState)
        val peerSession = created.session
        var receiver: TrustedPairReceiver? = null
        try {
            val joined = joinManager().join(
                peerDeviceId = peerDevice,
                groupId = groupId,
                ref = issued.ref,
                welcome = created.welcome,
                ratchetTree = created.ratchetTree,
            )
            receiver = joined

            val plaintext = "secret before session loss".toByteArray(Charsets.UTF_8)
            val ciphertext = peerSend(peerSession, peerState, ownState, plaintext)

            signedIn = false
            val sessionError = expectFailure { joined.decrypt(aad, ciphertext) }
            assertTrue(sessionError is DeviceIdentityUnauthenticatedException)

            signedIn = true
            val closedError = expectFailure { joined.decrypt(aad, ciphertext) }
            assertTrue(closedError is TrustedPairJoinException)
        } finally {
            signedIn = true
            receiver?.close()
            peerSession.destroy()
        }
    }
}
