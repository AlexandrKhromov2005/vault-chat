package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.*
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode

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
