package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceChallenge
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceDto
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.ProviderException
import java.util.Base64
import java.util.Collections

class DeviceIdentityManagerTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val server = "https://vault.example"
    private val userId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val otherDeviceId = "44444444-4444-4444-8444-444444444444"
    private val enrolledAt = "2026-12-18T12:00:00Z"
    private val revokedAt = "2026-12-18T13:00:00Z"
    private val encoder = Base64.getEncoder()

    private fun signedIn(): SessionState.SignedIn = SessionState.SignedIn(
        ServerAddress.parse(server, allowLocalCleartext = false),
        userId,
        "alice",
    )

    private fun store(root: File, cipher: SessionCipher = SyntheticJceCipher()): EncryptedFileDeviceIdentityStore =
        EncryptedFileDeviceIdentityStore(
            rootDir = root,
            server = server,
            userId = userId,
            cipher = cipher,
            io = Dispatchers.IO,
        )

    @Test
    fun firstSetupPersistsLocalKeyBeforeChallengeAndSignsTheCanonicalStatement() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val api = FakeDeviceIdentityApi()
        val manager = DeviceIdentityManager(store, api)
        val session = signedIn()
        api.expectedUserId = userId
        api.challengeHook = {
            assertEquals(DeviceIdentityState.LOCAL, store.load()?.state)
        }

        val registered = manager.setup(session)

        assertEquals(DeviceIdentityState.REGISTERED, registered.state)
        assertEquals(server, registered.server)
        assertEquals(userId, registered.userId)
        assertEquals(enrolledAt, registered.enrolledAt)
        assertTrue(DeviceIdentityCrypto.isCanonicalUuid(registered.deviceId))
        assertEquals(32, registered.publicKey.size)
        assertEquals(DeviceIdentityCrypto.fingerprint(registered.publicKey), registered.fingerprint)
        assertEquals(listOf("challenge", "complete"), api.calls)
        assertEquals(1, api.challengeCount)
        assertEquals(1, api.completeCount)
        assertEquals(0, api.getCount)
        assertTrue("signature was not over the canonical statement", api.completeSignatureValid == true)
        assertEquals(registered.deviceId, api.lastChallengeDeviceId)
        assertEquals(encoder.encodeToString(registered.publicKey), api.lastChallengePublicKey)
        assertEquals(registered, store.load())
        assertSame(session, api.lastSession)
        assertEquals(44, api.lastChallengePublicKey!!.length)
        val storedSeed = cipher.encryptInputSnapshots.first()
        assertFalse(registered.toString().contains(encoder.encodeToString(storedSeed)))
        storedSeed.fill(0)
        assertEquals(0, cipher.destroyCalls)
    }

    @Test
    fun sameKeyRestartReconcilesRegisteredIdentityThroughGetWithoutChallenge() = runBlocking {
        val root = folder.newFolder()
        val key = SyntheticJceCipher.newKey()
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        val session = signedIn()
        val firstManager = DeviceIdentityManager(store(root, SyntheticJceCipher(key)), api)
        val first = firstManager.setup(session)

        api.calls.clear()
        val secondCipher = SyntheticJceCipher(key)
        val secondStore = store(root, secondCipher)
        val secondManager = DeviceIdentityManager(secondStore, api)
        val second = secondManager.setup(session)

        assertEquals(first, second)
        assertEquals(listOf("get"), api.calls)
        assertEquals(1, api.challengeCount)
        assertEquals(1, api.completeCount)
        assertEquals(1, api.getCount)
        assertEquals(0, secondCipher.encryptCalls)
        assertEquals(0, secondCipher.destroyCalls)
        assertEquals(first, secondStore.load())
    }

    @Test
    fun existingLocalIdentityFirstUsesGetToRecoverALostCompleteResponse() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val local = store.create()
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        api.enrolled = DeviceDto(
            deviceId = local.deviceId,
            publicKey = encoder.encodeToString(local.publicKey),
            algorithm = DeviceIdentityCrypto.ALGORITHM,
            enrolledAt = enrolledAt,
        )
        val manager = DeviceIdentityManager(store, api)

        val recovered = manager.setup(signedIn())

        assertEquals(DeviceIdentityState.REGISTERED, recovered.state)
        assertEquals(local.deviceId, recovered.deviceId)
        assertEquals(local.fingerprint, recovered.fingerprint)
        assertEquals(enrolledAt, recovered.enrolledAt)
        assertEquals(listOf("get"), api.calls)
        assertEquals(0, api.challengeCount)
        assertEquals(0, api.completeCount)
        assertEquals(0, cipher.destroyCalls)
    }

    @Test
    fun completeNetworkLossReconcilesThroughGetAndRecoversInOneSetup() = runBlocking {
        for (code in listOf(
            "network", "timeout", "unavailable", "internal", "invalid_response", "failed_precondition",
        )) {
            val root = folder.newFolder()
            val api = FakeDeviceIdentityApi()
            api.expectedUserId = userId
            api.completeErrorAfterStore = ApiException(statusFor(code), code, "ambiguous completion")
            val store = store(root)
            val manager = DeviceIdentityManager(store, api)

            val result = manager.setup(signedIn())

            assertEquals("$code did not reconcile to registered", DeviceIdentityState.REGISTERED, result.state)
            assertEquals("$code call sequence", listOf("challenge", "complete", "get"), api.calls)
            assertEquals(1, api.challengeCount)
            assertEquals(1, api.completeCount)
            assertEquals(1, api.getCount)
            assertTrue("$code signature", api.completeSignatureValid == true)
            assertEquals("$code", result, store.load())
        }
    }

    @Test
    fun lostCompleteResponseWhoseReconcileGetFailsCanRetryWithTheSameKeyAndNoNewChallenge() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        api.completeErrorAfterStore = ApiException(0, ApiException.NETWORK, "response lost")
        api.getHandler = { _, _ ->
            if (api.getCount == 1) throw ApiException(0, ApiException.NETWORK, "lookup offline")
            null
        }
        val manager = DeviceIdentityManager(store, api)

        expectRemote(ApiException.NETWORK) { manager.setup(signedIn()) }
        val local = store.load()
        assertTrue(local != null)
        val localIdentity = local!!
        assertEquals(DeviceIdentityState.LOCAL, localIdentity.state)
        assertEquals(1, api.challengeCount)
        assertEquals(1, api.completeCount)

        api.getHandler = null
        val recovered = manager.retry(signedIn())

        assertEquals(DeviceIdentityState.REGISTERED, recovered.state)
        assertEquals(localIdentity.deviceId, recovered.deviceId)
        assertEquals(localIdentity.fingerprint, recovered.fingerprint)
        assertEquals(1, api.challengeCount)
        assertEquals(1, api.completeCount)
        assertEquals(2, api.getCount)
        assertEquals(0, cipher.destroyCalls)
    }

    @Test
    fun setupNeverMakesMoreThanFourRestCallsAndReconcilesAnExistingLocalMissingRemotely() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val local = store.create()
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        api.completeErrorAfterStore = ApiException(0, ApiException.NETWORK, "response lost")
        api.getHandler = { _, base ->
            if (api.getCount == 1) null else base
        }
        val manager = DeviceIdentityManager(store, api)

        val result = manager.setup(signedIn())

        assertEquals(DeviceIdentityState.REGISTERED, result.state)
        assertEquals(local.deviceId, result.deviceId)
        assertEquals(local.fingerprint, result.fingerprint)
        assertEquals(listOf("get", "challenge", "complete", "get"), api.calls)
        assertEquals(4, api.calls.size)
        assertEquals(0, cipher.destroyCalls)
    }

    @Test
    fun malformedChallengeResponsesFailClosedBeforeComplete() = runBlocking {
        val cases: List<Pair<String, (DeviceChallenge) -> DeviceChallenge>> = listOf(
            "wrong audience" to { it.copy(audience = "another-audience") },
            "empty audience" to { it.copy(audience = "") },
            "noncanonical base64" to { it.copy(challenge = "A".repeat(42) + "B=") },
            "wrong challenge length" to { it.copy(challenge = encoder.encodeToString(ByteArray(31))) },
            "non-base64 challenge" to { it.copy(challenge = "not base64!") },
            "invalid expiry" to { it.copy(expiresAt = "not-a-timestamp") },
            "oversized expiry" to { it.copy(expiresAt = "2099-01-01T00:00:00Z" + "x".repeat(65)) },
        )
        for ((name, modifier) in cases) {
            val root = folder.newFolder()
            val store = store(root)
            val api = FakeDeviceIdentityApi()
            api.expectedUserId = userId
            api.challengeResponseModifier = modifier
            val manager = DeviceIdentityManager(store, api)

            expectRemote("invalid_response", name) { manager.setup(signedIn()) }

            assertEquals("$name: complete called", 0, api.completeCount)
            assertEquals("$name: state", DeviceIdentityState.LOCAL, store.load()?.state)
        }
    }

    @Test
    fun malformedCompleteResponseReconcilesThroughGetAndRecoversTheSameKey() = runBlocking {
        val otherKey = encoder.encodeToString(DeviceIdentityCrypto.derivePublicKey(ByteArray(32) { 0x19 }))
        val malformedCases: List<Pair<String, (DeviceDto) -> DeviceDto>> = listOf(
            "wrong key" to { it.copy(publicKey = otherKey) },
            "wrong algorithm" to { it.copy(algorithm = "x25519") },
            "wrong device id" to { it.copy(deviceId = otherDeviceId) },
            "malformed enrolled_at" to { it.copy(enrolledAt = "bad") },
            "malformed revoked_at" to { it.copy(revokedAt = "bad") },
            "noncanonical base64" to { it.copy(publicKey = nonCanonicalBase64(it.publicKey)) },
        )
        for ((name, modifier) in malformedCases) {
            val root = folder.newFolder()
            val cipher = SyntheticJceCipher()
            val store = store(root, cipher)
            val api = FakeDeviceIdentityApi()
            api.expectedUserId = userId
            api.completeResponseModifier = modifier
            val manager = DeviceIdentityManager(store, api)

            val recovered = manager.setup(signedIn())

            assertEquals("$name: state", DeviceIdentityState.REGISTERED, recovered.state)
            assertEquals("$name: enrolled_at", enrolledAt, recovered.enrolledAt)
            assertEquals("$name: calls", listOf("challenge", "complete", "get"), api.calls)
            assertEquals("$name: challenge", 1, api.challengeCount)
            assertEquals("$name: complete", 1, api.completeCount)
            assertEquals("$name: get", 1, api.getCount)
            assertTrue("$name: signature", api.completeSignatureValid == true)
            assertEquals("$name: same device", api.lastChallengeDeviceId, recovered.deviceId)
            assertEquals("$name: same key", api.lastChallengePublicKey, encoder.encodeToString(recovered.publicKey))
            assertEquals("$name: fingerprint", DeviceIdentityCrypto.fingerprint(recovered.publicKey), recovered.fingerprint)
            assertEquals("$name: stored", recovered, store.load())
            assertEquals("$name: key destroyed", 0, cipher.destroyCalls)
        }
    }

    @Test
    fun completeAndGetRejectWrongKeysRevocationMalformedAndMissingRecords() = runBlocking {
        val otherKey = encoder.encodeToString(DeviceIdentityCrypto.derivePublicKey(ByteArray(32) { 0x19 }))

        // Ambiguous malformed completion responses fail closed when the fetched
        // authoritative record conflicts, is revoked, malformed or missing.
        val completeGetCases: List<Pair<String, Pair<String, (DeviceDto?) -> DeviceDto?>>> = listOf(
            "wrong key" to ("key_conflict" to { it?.copy(publicKey = otherKey) }),
            "conflicting device id" to ("invalid_response" to { it?.copy(deviceId = otherDeviceId) }),
            "malformed algorithm" to ("invalid_response" to { it?.copy(algorithm = "rsa") }),
            "malformed timestamp" to ("invalid_response" to { it?.copy(enrolledAt = "bad") }),
            "malformed revoked_at" to ("invalid_response" to { it?.copy(revokedAt = "bad") }),
            "revoked" to ("remote_revoked" to { it?.copy(revokedAt = revokedAt) }),
            "missing" to ("invalid_response" to { null }),
        )
        for ((name, case) in completeGetCases) {
            val root = folder.newFolder()
            val cipher = SyntheticJceCipher()
            val store = store(root, cipher)
            val api = FakeDeviceIdentityApi()
            api.expectedUserId = userId
            api.completeResponseModifier = { it.copy(publicKey = otherKey) }
            val manager = DeviceIdentityManager(store, api)
            val (code, transform) = case
            api.getHandler = { _, base -> transform(base) }

            expectRemote(code, "complete-get $name") { manager.setup(signedIn()) }

            assertEquals("complete-get $name: state", DeviceIdentityState.LOCAL, store.load()?.state)
            assertEquals("complete-get $name: calls", listOf("challenge", "complete", "get"), api.calls)
            assertEquals("complete-get $name: get", 1, api.getCount)
            assertEquals("complete-get $name: key destroyed", 0, cipher.destroyCalls)
        }

        // A revocation reported directly by completion still fails closed without a lookup.
        val revokedRoot = folder.newFolder()
        val revokedCipher = SyntheticJceCipher()
        val revokedStore = store(revokedRoot, revokedCipher)
        val revokedApi = FakeDeviceIdentityApi()
        revokedApi.expectedUserId = userId
        revokedApi.completeResponseModifier = { it.copy(revokedAt = revokedAt) }
        val revokedManager = DeviceIdentityManager(revokedStore, revokedApi)

        expectRemote("remote_revoked", "complete revoked") { revokedManager.setup(signedIn()) }

        assertEquals(DeviceIdentityState.LOCAL, revokedStore.load()?.state)
        assertEquals(0, revokedApi.getCount)
        assertEquals(0, revokedCipher.destroyCalls)

        // Existing local identities reconcile through GetDevice and fail closed on key,
        // revocation and malformed remote records.
        val getCases: List<Pair<String, Pair<String, (DeviceDto?) -> DeviceDto?>>> = listOf(
            "wrong key" to ("key_conflict" to { it?.copy(publicKey = otherKey) }),
            "malformed device id" to ("invalid_response" to { it?.copy(deviceId = "not-a-uuid") }),
            "malformed algorithm" to ("invalid_response" to { it?.copy(algorithm = "rsa") }),
            "malformed timestamp" to ("invalid_response" to { it?.copy(enrolledAt = "bad") }),
            "malformed revoked_at" to ("invalid_response" to { it?.copy(revokedAt = "bad") }),
            "revoked" to ("remote_revoked" to { it?.copy(revokedAt = revokedAt) }),
        )
        for ((name, case) in getCases) {
            val root = folder.newFolder()
            val cipher = SyntheticJceCipher()
            val store = store(root, cipher)
            val local = store.create()
            val api = FakeDeviceIdentityApi()
            api.expectedUserId = userId
            api.enrolled = DeviceDto(
                deviceId = local.deviceId,
                publicKey = encoder.encodeToString(local.publicKey),
                algorithm = DeviceIdentityCrypto.ALGORITHM,
                enrolledAt = enrolledAt,
            )
            val manager = DeviceIdentityManager(store, api)
            val (code, transform) = case
            api.getHandler = { _, base -> transform(base) }

            expectRemote(code, "get $name") { manager.setup(signedIn()) }

            val kept = store.load()
            assertEquals("get $name: state", DeviceIdentityState.LOCAL, kept?.state)
            assertEquals("get $name: same key", local.publicKey.toList(), kept?.publicKey?.toList())
            assertEquals("get $name: challenge", 0, api.challengeCount)
            assertEquals("get $name: complete", 0, api.completeCount)
            assertEquals("get $name: key destroyed", 0, cipher.destroyCalls)
        }

        // A registered identity whose remote record disappeared fails closed.
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        val manager = DeviceIdentityManager(store, api)
        val session = signedIn()
        val registered = manager.setup(session)
        api.enrolled = null
        api.calls.clear()

        expectRemote("remote_missing") { manager.reconcile(session) }
        expectRemote("remote_missing") { manager.setup(session) }
        assertEquals(DeviceIdentityState.REGISTERED, store.load()?.state)
        assertEquals(registered.deviceId, store.load()?.deviceId)
        assertEquals(listOf("get", "get"), api.calls)
        assertEquals(0, cipher.destroyCalls)
    }

    @Test
    fun alreadyExistsIsKeyConflictAndCompletePreconditionAmbiguityReturnsTheOriginalErrorWhenMissing() = runBlocking {
        val root = folder.newFolder()
        val store = store(root)
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        api.completeErrorBeforeStore = ApiException(409, "already_exists", "conflicting key")
        val manager = DeviceIdentityManager(store, api)

        expectRemote("key_conflict") { manager.setup(signedIn()) }
        assertEquals(0, api.getCount)
        assertEquals(DeviceIdentityState.LOCAL, store.load()?.state)

        val root2 = folder.newFolder()
        val store2 = store(root2)
        val api2 = FakeDeviceIdentityApi()
        api2.expectedUserId = userId
        api2.completeErrorBeforeStore = ApiException(409, "failed_precondition", "invalid proof")
        val manager2 = DeviceIdentityManager(store2, api2)

        expectRemote("failed_precondition") { manager2.setup(signedIn()) }
        assertEquals(listOf("challenge", "complete", "get"), api2.calls)
        assertEquals(DeviceIdentityState.LOCAL, store2.load()?.state)
    }

    @Test
    fun concurrentManagersWithTheSameStoreLockShareOneIdentityAndOneChallenge() = runBlocking {
        val root = folder.newFolder()
        val key = SyntheticJceCipher.newKey()
        val ciphers = List(2) { SyntheticJceCipher(key) }
        val stores = ciphers.map { store(root, it) }
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        api.challengeHook = {
            if (api.challengeCount == 1) {
                entered.complete(Unit)
                release.await()
            }
        }
        val session = signedIn()
        val first = DeviceIdentityManager(stores[0], api)
        val second = DeviceIdentityManager(stores[1], api)

        val firstResult = async(Dispatchers.Default) { first.setup(session) }
        withTimeout(5_000) { entered.await() }
        val secondResult = async(Dispatchers.Default) { second.setup(session) }
        delay(150)
        assertEquals(1, api.challengeCount)
        assertEquals(0, api.completeCount)
        assertEquals(0, api.getCount)
        assertEquals(listOf("challenge"), api.calls)
        assertEquals(1, api.maxActiveCalls)
        release.complete(Unit)
        val results = listOf(firstResult, secondResult).awaitAll()
        val a = results[0]
        val b = results[1]

        assertEquals(a, b)
        assertEquals(DeviceIdentityState.REGISTERED, a.state)
        assertEquals(1, api.challengeCount)
        assertEquals(1, api.completeCount)
        assertEquals(1, api.getCount)
        assertEquals(listOf("challenge", "complete", "get"), api.calls)
        assertEquals(1, api.maxActiveCalls)
        assertEquals(listOf(2, 0), ciphers.map { it.encryptCalls })
        assertEquals(0, ciphers.sumOf { it.destroyCalls })
    }

    @Test
    fun sessionChangeAfterAResponsePreventsMarkRegisteredAndFailsClosed() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        api.expireSessionAfterComplete = true
        val manager = DeviceIdentityManager(store, api)
        val session = signedIn()

        expectRemote("unauthenticated") { manager.setup(session) }

        val local = store.load()
        assertEquals(DeviceIdentityState.LOCAL, local?.state)
        assertNull(local?.enrolledAt)
        assertEquals(1, api.challengeCount)
        assertEquals(1, api.completeCount)
        assertEquals("old-session response reconciled or changed state", 0, api.getCount)
        assertFalse(cipher.destroyed)

        // A new explicit setup with the same key may reconcile the committed record.
        api.currentSession = true
        api.expireSessionAfterComplete = false
        val recovered = manager.setup(session)
        assertEquals(DeviceIdentityState.REGISTERED, recovered.state)
        assertEquals(local?.deviceId, recovered.deviceId)
        assertEquals(1, api.challengeCount)
        assertEquals(1, api.completeCount)
        assertEquals(1, api.getCount)
    }

    @Test
    fun sessionChangeAfterGetResponseDoesNotMarkLocalIdentityRegistered() = runBlocking {
        val root = folder.newFolder()
        val store = store(root)
        val local = store.create()
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        api.expireSessionAfterGet = true
        api.enrolled = DeviceDto(
            deviceId = local.deviceId,
            publicKey = encoder.encodeToString(local.publicKey),
            algorithm = DeviceIdentityCrypto.ALGORITHM,
            enrolledAt = enrolledAt,
        )
        val manager = DeviceIdentityManager(store, api)

        expectRemote("unauthenticated") { manager.setup(signedIn()) }

        assertEquals(DeviceIdentityState.LOCAL, store.load()?.state)
        assertEquals(1, api.getCount)
        assertEquals(0, api.challengeCount)
    }

    @Test
    fun forgetPersistsTheTombstoneBeforeDeleteTreats404AsRevokedAndRetriesExplicitly() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        val manager = DeviceIdentityManager(store, api)
        val session = signedIn()
        val registered = manager.setup(session)
        api.calls.clear()
        var stateDuringRevoke: DeviceIdentityState? = null
        api.revokeHandler = { _, base ->
            stateDuringRevoke = store.load()?.state
            base
        }

        manager.forget(session)

        assertEquals(DeviceIdentityState.REVOCATION_PENDING, stateDuringRevoke)
        assertEquals(listOf("revoke"), api.calls)
        assertNull(store.load())
        assertTrue(cipher.destroyed)
        assertEquals(1, cipher.destroyCalls)

        // A 404 (false) is treated as already revoked and completes local cleanup.
        val root404 = folder.newFolder()
        val cipher404 = SyntheticJceCipher()
        val store404 = store(root404, cipher404)
        val api404 = FakeDeviceIdentityApi()
        api404.expectedUserId = userId
        val manager404 = DeviceIdentityManager(store404, api404)
        manager404.setup(session)
        api404.enrolled = null
        api404.revokedRecord = null
        manager404.forget(session)
        assertNull(store404.load())
        assertTrue(cipher404.destroyed)
        assertEquals(1, api404.revokeCount)

        // A failed DELETE leaves a pending tombstone for an explicit retry, with no background retry.
        val rootRetry = folder.newFolder()
        val cipherRetry = SyntheticJceCipher()
        val storeRetry = store(rootRetry, cipherRetry)
        val apiRetry = FakeDeviceIdentityApi()
        apiRetry.expectedUserId = userId
        val managerRetry = DeviceIdentityManager(storeRetry, apiRetry)
        managerRetry.setup(session)
        apiRetry.revokeHandler = { _, base ->
            if (apiRetry.revokeCount == 1) throw ApiException(0, ApiException.NETWORK, "offline") else base
        }
        apiRetry.calls.clear()

        val pending = expectPending { managerRetry.forget(session) }

        assertEquals("revocation_pending", pending.code)
        assertEquals(listOf("revoke"), apiRetry.calls)
        assertEquals(1, apiRetry.revokeCount)
        assertEquals(DeviceIdentityState.REVOCATION_PENDING, storeRetry.load()?.state)
        assertTrue(storeRetry.identityFile.exists())
        assertFalse(cipherRetry.destroyed)
        assertEquals(0, cipherRetry.destroyCalls)
        assertEquals("forget must not retry in the background", 1, apiRetry.revokeCount)

        val retried = managerRetry.forget(session)

        assertEquals(retried, Unit)
        assertEquals(2, apiRetry.revokeCount)
        assertNull(storeRetry.load())
        assertTrue(cipherRetry.destroyed)
        assertEquals(1, cipherRetry.destroyCalls)
        assertTrue(registered.deviceId.isNotEmpty())
    }

    @Test
    fun forgetRequiresCurrentSessionAfterDeleteBeforeLocalCleanupAndRetriesLater() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        val manager = DeviceIdentityManager(store, api)
        val session = signedIn()
        manager.setup(session)
        api.expireSessionAfterRevoke = true

        val pending = expectPending { manager.forget(session) }

        assertEquals("revocation_pending", pending.code)
        assertEquals(1, api.revokeCount)
        assertEquals(DeviceIdentityState.REVOCATION_PENDING, store.load()?.state)
        assertTrue(store.identityFile.exists())
        assertFalse(cipher.destroyed)
        assertEquals(0, cipher.destroyCalls)

        api.currentSession = true
        api.expireSessionAfterRevoke = false
        manager.forget(session)

        assertNull(store.load())
        assertTrue(cipher.destroyed)
        assertEquals(1, cipher.destroyCalls)
        assertEquals(2, api.revokeCount)
    }

    @Test
    fun repeatedForgetFinishesDestroyingAnOrphanedKeyAfterTombstoneFileWasRemoved() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val api = FakeDeviceIdentityApi()
        api.expectedUserId = userId
        val manager = DeviceIdentityManager(store, api)
        val session = signedIn()
        manager.setup(session)
        api.calls.clear()
        cipher.failDestroy = ProviderException("keystore busy")

        val first = expectPending { manager.forget(session) }

        assertEquals("revocation_pending", first.code)
        assertFalse("tombstone was deleted before key destruction failed", store.identityFile.exists())
        assertFalse(cipher.destroyed)
        assertEquals(1, cipher.destroyCalls)
        assertEquals(listOf("revoke"), api.calls)
        assertEquals(BeginForgetResult.None, store.beginForget())

        // The explicit retry has no file, yet still attempts to destroy the orphaned key.
        expectPending { manager.forget(session) }

        assertEquals(2, cipher.destroyCalls)
        assertFalse(cipher.destroyed)
        assertNull(store.load())
        assertEquals("no second network revoke without a tombstone", listOf("revoke"), api.calls)

        cipher.failDestroy = null
        manager.forget(session)

        assertEquals(3, cipher.destroyCalls)
        assertTrue(cipher.destroyed)
        assertNull(store.load())
        assertEquals(listOf("revoke"), api.calls)
    }

    @Test
    fun localStatusIsReadOnlyAndReturnsOnlyPublicMetadata() = runBlocking {
        val root = folder.newFolder()
        val cipher = SyntheticJceCipher()
        val store = store(root, cipher)
        val api = FakeDeviceIdentityApi()
        val manager = DeviceIdentityManager(store, api)

        assertNull(manager.status())
        assertTrue(api.calls.isEmpty())

        val created = store.create()
        val status = manager.status()
        assertEquals(created, status)
        assertEquals(DeviceIdentityState.LOCAL, status?.state)
        assertTrue(api.calls.isEmpty())
        assertEquals(created.fingerprint, status?.fingerprint)
        assertFalse(status.toString().contains("encrypted"))
        assertFalse(status.toString().contains("seed"))
        assertTrue(cipher.lastEncryptInput!!.all { it == 0.toByte() })
    }

    private fun nonCanonicalBase64(value: String): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        require(value.endsWith("=") && !value.endsWith("==")) { "expected one base64 padding byte" }
        val lastDataIndex = alphabet.indexOf(value[value.length - 2])
        return value.substring(0, value.length - 2) + alphabet[lastDataIndex + 1] + "="
    }

    private fun statusFor(code: String): Int = when (code) {
        "unavailable" -> 503
        "timeout" -> 504
        "internal" -> 500
        "failed_precondition" -> 409
        "invalid_response" -> 200
        else -> 0
    }

    private suspend fun expectRemote(code: String, label: String = "", block: suspend () -> Unit) {
        try {
            block()
        } catch (e: DeviceIdentityRemoteException) {
            assertEquals("$label: code", code, e.code)
            return
        } catch (e: Throwable) {
            fail("$label: expected DeviceIdentityRemoteException($code), got $e")
            return
        }
        fail("$label: expected DeviceIdentityRemoteException($code)")
    }

    private suspend fun expectPending(block: suspend () -> Unit): DeviceIdentityRevocationPendingException {
        try {
            block()
        } catch (e: DeviceIdentityRevocationPendingException) {
            return e
        } catch (e: Throwable) {
            fail("expected DeviceIdentityRevocationPendingException, got $e")
        }
        fail("expected DeviceIdentityRevocationPendingException")
        throw AssertionError()
    }
}

private class FakeDeviceIdentityApi : DeviceIdentityApi {
    var expectedUserId: String? = null
    var currentSession = true
    var enrolledAt = "2026-12-18T12:00:00Z"
    var enrolled: DeviceDto? = null
    var revokedRecord: DeviceDto? = null
    var challengeHook: (suspend () -> Unit)? = null
    var challengeResponseModifier: (DeviceChallenge) -> DeviceChallenge = { it }
    var completeResponseModifier: (DeviceDto) -> DeviceDto = { it }
    var completeErrorBeforeStore: Exception? = null
    var completeErrorAfterStore: Exception? = null
    var getHandler: (suspend (String, DeviceDto?) -> DeviceDto?)? = null
    var revokeHandler: (suspend (String, Boolean) -> Boolean)? = null
    var expireSessionAfterComplete = false
    var expireSessionAfterGet = false
    var expireSessionAfterRevoke = false

    val calls: MutableList<String> = Collections.synchronizedList(mutableListOf<String>())
    var challengeCount = 0
        private set
    var completeCount = 0
        private set
    var getCount = 0
        private set
    var revokeCount = 0
        private set
    var completeSignatureValid: Boolean? = null
        private set
    var lastSession: SessionState.SignedIn? = null
        private set
    var lastChallengeDeviceId: String? = null
        private set
    var lastChallengePublicKey: String? = null
        private set
    var lastChallenge: ByteArray? = null
        private set
    var activeCalls = 0
        private set
    var maxActiveCalls = 0
        private set

    override fun isCurrentSession(session: SessionState.SignedIn): Boolean =
        currentSession && (expectedUserId == null || session.userId == expectedUserId)

    override suspend fun challenge(
        session: SessionState.SignedIn,
        deviceId: String,
        publicKey: String,
    ): DeviceChallenge = tracked("challenge") {
        lastSession = session
        challengeCount++
        lastChallengeDeviceId = deviceId
        lastChallengePublicKey = publicKey
        challengeHook?.invoke()
        val bytes = ByteArray(32) { (0x50 + challengeCount).toByte() }
        lastChallenge = bytes
        challengeResponseModifier(
            DeviceChallenge(
                challenge = Base64.getEncoder().encodeToString(bytes),
                expiresAt = "2099-01-01T00:00:00Z",
                audience = DeviceIdentityCrypto.ENROLLMENT_AUDIENCE,
            ),
        )
    }

    override suspend fun complete(
        session: SessionState.SignedIn,
        deviceId: String,
        publicKey: String,
        challenge: String,
        signature: String,
    ): DeviceDto = tracked("complete") {
        lastSession = session
        completeCount++
        completeErrorBeforeStore?.let { throw it }
        val publicKeyBytes = Base64.getDecoder().decode(publicKey)
        val challengeBytes = Base64.getDecoder().decode(challenge)
        val signatureBytes = Base64.getDecoder().decode(signature)
        completeSignatureValid = DeviceIdentityCrypto.verifyEnrollmentStatement(
            publicKeyBytes,
            DeviceIdentityCrypto.canonicalEnrollmentStatement(
                userId = session.userId,
                deviceId = deviceId,
                challenge = challengeBytes,
                publicKey = publicKeyBytes,
            ),
            signatureBytes,
        )
        val record = DeviceDto(
            deviceId = deviceId,
            publicKey = publicKey,
            algorithm = DeviceIdentityCrypto.ALGORITHM,
            enrolledAt = enrolledAt,
        )
        enrolled = record
        revokedRecord = null
        completeErrorAfterStore?.let { throw it }
        val response = completeResponseModifier(record)
        if (expireSessionAfterComplete) currentSession = false
        response
    }

    override suspend fun getDevice(session: SessionState.SignedIn, deviceId: String): DeviceDto? =
        tracked("get") {
            lastSession = session
            getCount++
            val base = when {
                revokedRecord?.deviceId == deviceId -> revokedRecord
                enrolled?.deviceId == deviceId -> enrolled
                else -> null
            }
            val handler = getHandler
            val result = if (handler != null) handler.invoke(deviceId, base) else base
            if (expireSessionAfterGet) currentSession = false
            result
        }

    override suspend fun revokeDevice(session: SessionState.SignedIn, deviceId: String): Boolean =
        tracked("revoke") {
            lastSession = session
            revokeCount++
            val base = when {
                enrolled?.deviceId == deviceId -> {
                    val current = enrolled!!
                    revokedRecord = current.copy(revokedAt = "2026-12-18T13:00:00Z")
                    enrolled = null
                    true
                }
                revokedRecord?.deviceId == deviceId -> true
                else -> false
            }
            val handler = revokeHandler
            val result = if (handler != null) handler.invoke(deviceId, base) else base
            if (expireSessionAfterRevoke) currentSession = false
            result
        }

    private suspend fun <T> tracked(name: String, block: suspend () -> T): T {
        calls += name
        activeCalls++
        if (activeCalls > maxActiveCalls) maxActiveCalls = activeCalls
        try {
            return block()
        } finally {
            activeCalls--
        }
    }
}
