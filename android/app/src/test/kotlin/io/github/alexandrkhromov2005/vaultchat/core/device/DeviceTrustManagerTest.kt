package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustDto
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustPublishRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue

import org.junit.Test

class DeviceTrustManagerTest {
    private val server = "https://vault.example"
    private val account = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val subject = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    private val device = "33333333-3333-4333-8333-333333333333"
    private val otherDevice = "44444444-4444-4444-8444-444444444444"
    private val listWire = "deadbeef"
    private val linkWire = "c0ffee"
    private val now = 1800000100uL
    private val v1 = state(subject, 1)
    private val v2 = state(subject, 2)
    private val v3 = state(subject, 3)

    private fun link(user: String) =
        """{"user_id":"$user","list_version":2,"old_device_id":"$device","old_public_key":"${"01".repeat(32)}","new_device_id":"$otherDevice"}"""

    private fun state(user: String, version: Int): String =
        """{"user_id":"$user","version":$version,"entries":[],"challenge_tombstones":[]}"""

    private fun signedIn(userId: String = account): SessionState.SignedIn = SessionState.SignedIn(
        ServerAddress.parse(server, allowLocalCleartext = false), userId, "alice",
    )

    private inner class FakeStore(initial: DeviceTrustSnapshot = DeviceTrustSnapshot(null, null)) : DeviceTrustStore {
        private val mutex = Mutex()
        private var snapshot = initial
        var failWrites = false
        var writes = 0
        fun setSnapshot(snapshot: DeviceTrustSnapshot) {
            this.snapshot = snapshot
        }
        override suspend fun load(): DeviceTrustSnapshot = mutex.withLock { snapshot }
        override suspend fun compareAndWrite(
            expected: DeviceTrustSnapshot,
            replacement: DeviceTrustSnapshot,
        ): DeviceTrustSnapshot = mutex.withLock {
            if (snapshot != expected) throw DeviceTrustConflictException()
            if (failWrites) throw DeviceTrustStorageException("synthetic write failure")
            snapshot = replacement
            writes++
            snapshot
        }
    }

    private inner class FakeEngine : DeviceTrustEngine {
        val calls = mutableListOf<String>()
        var metadataJson =
            """{"ref":"${"ab".repeat(32)}","user_id":"$subject","device_id":"$device","trust_version":"1","ciphersuite":1,"not_before":"1700000000","not_after":"1900000000","last_resort":false}"""
        var metadataState: String? = null
        var metadataUser: String? = null
        var metadataDevice: String? = null
        var metadataKeyPackage: String? = null
        var metadataNow: ULong? = null
        var metadataCalls = 0
        var metadataFailure: Throwable? = null
        var onMetadata: (() -> Unit)? = null
        override fun decodeList(wire: String): String = calls.add("decodeList").let { v2 }
        override fun decodeLink(wire: String): String = calls.add("decodeLink").let { link(subject) }
        override fun bootstrap(stateJson: String): String = calls.add("bootstrap").let { stateJson }
        override fun acceptAdd(stateJson: String, linkWire: String, listWire: String, now: ULong): String =
            calls.add("add").let { stateJson.replace("\"version\":1", "\"version\":2") }
        override fun acceptRevokeOrUpdate(stateJson: String, listWire: String, now: ULong): String =
            calls.add("revoke").let { v3 }
        override fun listSigningPayload(unsignedJson: String): String = "00"
        override fun linkSigningPayload(unsignedJson: String): String = "01"
        override fun assembleList(signedJson: String): String = signedJson
        override fun assembleLink(signedJson: String): String = signedJson
        override fun encodeList(signedJson: String): String = listWire
        override fun encodeLink(signedJson: String): String = linkWire
        override fun keyPackageMetadata(
            stateJson: String,
            expectedUserId: String,
            expectedDeviceId: String,
            keyPackageHex: String,
            now: ULong,
        ): String {
            calls.add("keyPackageMetadata")
            metadataCalls++
            metadataState = stateJson
            metadataUser = expectedUserId
            metadataDevice = expectedDeviceId
            metadataKeyPackage = keyPackageHex
            metadataNow = now
            onMetadata?.invoke()
            metadataFailure?.let { throw it }
            return metadataJson
        }
    }

    private inner class FakeSigner : DeviceTrustIdentitySigner {
        val metadata = DeviceIdentityMetadata(
            server, account, device, ByteArray(32) { 1 }, "ab".repeat(32),
            DeviceIdentityState.REGISTERED, "2026-12-18T12:00:00Z",
        )
        val signedPayloads = mutableListOf<ByteArray>()
        override suspend fun registeredIdentity(): DeviceIdentityMetadata = metadata
        override suspend fun sign(identity: DeviceIdentityMetadata, payload: ByteArray): ByteArray {
            signedPayloads += payload.copyOf()
            return ByteArray(64) { 0x11 }
        }
    }

    private inner class FakeApi : DeviceTrustApi {
        var current = true
        var remote = DeviceTrustDto(subject, 2, listWire, linkWire, "2026-12-18T12:00:00Z")
        var stored: DeviceTrustDto? = null
        var losePublishResponse = false
        var conflict = false
        var onPublish: (() -> Unit)? = null
        val requests = mutableListOf<DeviceTrustPublishRequest>()
        var gets = 0
        override fun isCurrentSession(session: SessionState.SignedIn): Boolean = current
        override suspend fun get(session: SessionState.SignedIn, userId: String): DeviceTrustDto {
            assertCurrentSession(session)
            gets++
            return stored ?: remote
        }
        override suspend fun publish(
            session: SessionState.SignedIn,
            request: DeviceTrustPublishRequest,
        ): DeviceTrustDto {
            assertCurrentSession(session)
            requests += request
            if (conflict) throw ApiException(409, "already_exists", "conflict")
            stored = DeviceTrustDto(account, request.version, request.listWire, request.linkWire, remote.updatedAt)
            onPublish?.invoke()
            if (losePublishResponse) throw ApiException(0, "network", "lost response")
            return stored!!
        }
    }

    private fun manager(
        store: DeviceTrustStore,
        engine: DeviceTrustEngine,
        api: DeviceTrustApi,
        signer: DeviceTrustIdentitySigner = FakeSigner(),
        subjectUserId: String = subject,
    ) = DeviceTrustManager(store, api, engine, signer, server, account, subjectUserId)

    @Test
    fun previewDecodesWithoutTrustAndExplicitTransitionsUseCas() = runBlocking {
        val store = FakeStore()
        val engine = FakeEngine()
        val api = FakeApi()
        val manager = manager(store, engine, api)
        val session = signedIn()

        val preview = manager.preview(session)
        assertEquals(v2, preview.listJson)
        assertEquals(link(subject), preview.linkJson)
        assertEquals(2uL, preview.version)
        assertEquals(DeviceTrustSnapshot(null, null), store.load())

        val accepted = manager.bootstrap(session, v1)
        assertEquals(DeviceTrustAccepted(v1, 1uL), accepted)
        assertEquals(DeviceTrustAccepted(v2, 2uL), manager.acceptAdd(session, listWire, linkWire, now))
        assertEquals(DeviceTrustAccepted(v3, 3uL), manager.acceptRevokeOrUpdate(session, listWire, now))
        assertEquals(DeviceTrustAccepted(v3, 3uL), manager.status(session).accepted)
        assertEquals(listOf("decodeList", "decodeLink", "bootstrap", "add", "revoke"), engine.calls)
        assertEquals(1, api.gets)
    }

    @Test
    fun concurrentTransitionsHaveOneWinnerAndFailuresDoNotAdvanceState() = runBlocking {
        val store = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(v1, 1uL), null))
        val engine = FakeEngine()
        val api = FakeApi()
        val manager = manager(store, engine, api)
        val session = signedIn()
        val first = async { runCatching { manager.acceptAdd(session, listWire, linkWire, now) } }
        val second = async { runCatching { manager.acceptAdd(session, listWire, linkWire, now) } }
        val results = listOf(first.await(), second.await())
        assertEquals(1, results.count { it.isSuccess })
        assertEquals(1, results.count { it.exceptionOrNull() is DeviceTrustConflictException })
        assertEquals(DeviceTrustAccepted(v2, 2uL), store.load().accepted)

        store.failWrites = true
        val failed = runCatching { manager.acceptRevokeOrUpdate(session, listWire, now) }
        assertTrue(failed.exceptionOrNull() is DeviceTrustStorageException)
        assertEquals(DeviceTrustAccepted(v2, 2uL), store.load().accepted)
    }

    @Test
    fun malformedPreviewAndSessionSwitchCannotWriteTrust() = runBlocking {
        val store = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(v1, 1uL), null))
        val engine = FakeEngine()
        val api = FakeApi()
        val manager = manager(store, engine, api)
        for (response in listOf(
            DeviceTrustDto(account, 2, listWire, linkWire, "2026-12-18T12:00:00Z"),
            DeviceTrustDto(subject, 0, listWire, linkWire, "2026-12-18T12:00:00Z"),
            DeviceTrustDto(subject, 2, "ZZ", linkWire, "2026-12-18T12:00:00Z"),
            DeviceTrustDto(subject, 2, "00".repeat(65537), linkWire, "2026-12-18T12:00:00Z"),
        )) {
            api.remote = response
            assertTrue(runCatching { manager.preview(signedIn()) }.isFailure)
        }
        assertEquals(DeviceTrustAccepted(v1, 1uL), store.load().accepted)
        assertEquals(0, engine.calls.size)

        api.current = false
        assertTrue(runCatching { manager.acceptAdd(signedIn(), listWire, linkWire, now) }.isFailure)
        assertEquals(DeviceTrustAccepted(v1, 1uL), store.load().accepted)
        assertTrue(runCatching { manager.status(signedIn()) }.isFailure)
    }

    @Test
    fun publicationReconcilesExactPendingAndRetriesAfterCommitFailure() = runBlocking {
        for (lostResponse in listOf(false, true)) {
            val store = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(state(account, 1), 1uL), null))
            val engine = FakeEngine()
            val api = FakeApi().apply {
                remote = remote.copy(userId = account)
                losePublishResponse = lostResponse
            }
            val signer = FakeSigner()
            val manager = manager(store, engine, api, signer, account)
            val request = DeviceTrustPublicationRequest(
                state(account, 2), listOf(DeviceTrustSignature(otherDevice, "22".repeat(64))),
                link(account), DeviceTrustLinkSignatures(newSignature = "33".repeat(64)),
                DeviceTrustLinkRole.OLD, now,
            )
            val accepted = manager.publish(signedIn(), request)
            assertEquals(2uL, accepted.version)
            assertNull(store.load().pending)
            assertEquals(2, signer.signedPayloads.size)
            assertEquals(if (lostResponse) 1 else 0, api.gets)

            val retryStore = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(state(account, 1), 1uL), null))
            val retryApi = FakeApi().apply { remote = remote.copy(userId = account) }
            val retryManager = manager(retryStore, engine, retryApi, signer, account)
            retryStore.failWrites = false
            retryApi.onPublish = { retryStore.failWrites = true }
            assertTrue(runCatching { retryManager.publish(signedIn(), request) }.isFailure)
            val pending = retryStore.load().pending
            assertEquals(2uL, pending?.version)
            retryStore.failWrites = false
            retryApi.onPublish = null
            assertEquals(2uL, retryManager.retryPublication(signedIn()).version)
            assertEquals(2, retryApi.requests.size)
            assertEquals(retryApi.requests[0], retryApi.requests[1])
        }
    }

    private fun publication() = DeviceTrustPublicationRequest(
        state(account, 2), listOf(DeviceTrustSignature(otherDevice, "22".repeat(64))),
        link(account), DeviceTrustLinkSignatures(newSignature = "33".repeat(64)), DeviceTrustLinkRole.OLD, now,
    )

    @Test
    fun wrongLocalKeyAndDuplicatePeersAreRejectedBeforeSigning() = runBlocking {
        val request = publication()
        for (invalid in listOf(
            request.copy(unsignedLinkJson = request.unsignedLinkJson.replace("01".repeat(32), "02".repeat(32))),
            request.copy(peerListSignatures = request.peerListSignatures + request.peerListSignatures),
        )) {
            val store = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(state(account, 1), 1uL), null))
            val signer = FakeSigner()
            val api = FakeApi()
            val manager = manager(store, FakeEngine(), api, signer, account)
            runCatching { manager.publish(signedIn(), invalid) }
            assertTrue(signer.signedPayloads.isEmpty())
            assertEquals(0, store.writes)
            assertTrue(api.requests.isEmpty())
        }
    }

    @Test
    fun sessionLossAndConflictLeavePendingWithoutAutomaticRetry() = runBlocking {
        for (conflict in listOf(true, false)) {
            val store = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(state(account, 1), 1uL), null))
            val api = FakeApi()
            api.conflict = conflict
            api.onPublish = { api.current = false }
            val manager = manager(store, FakeEngine(), api, FakeSigner(), account)
            assertTrue(runCatching { manager.publish(signedIn(), publication()) }.isFailure)
            assertEquals(1uL, store.load().accepted?.version)
            assertEquals(2uL, store.load().pending?.version)
            assertEquals(0, api.gets)
            assertEquals(1, api.requests.size)
        }
    }

    @Test
    fun untrustedTargetsAndOversizedInputNeverReachNative() = runBlocking {
        val engine = FakeEngine()
        val store = FakeStore()
        val manager = manager(store, engine, FakeApi())
        assertTrue(runCatching { manager.bootstrap(signedIn(), " ".repeat(262145)) }.isFailure)
        assertTrue(runCatching { manager.bootstrap(signedIn(subject), v1) }.isFailure)
        assertTrue(runCatching { manager.publish(signedIn(), publication()) }.isFailure)
        assertEquals(0, engine.calls.size)
        assertEquals(0, store.writes)
    }

    @Test
    fun keyPackageMetadataUsesAcceptedSnapshotAndCallsNativeWithoutWritesOrNetwork() = runBlocking {
        val store = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(v1, 1uL), null))
        val engine = FakeEngine()
        val api = FakeApi()
        val manager = manager(store, engine, api)
        val keyPackage = "00112233"

        val result = manager.keyPackageMetadata(signedIn(), device, keyPackage)

        assertEquals(engine.metadataJson, result)
        assertEquals(v1, engine.metadataState)
        assertEquals(subject, engine.metadataUser)
        assertEquals(device, engine.metadataDevice)
        assertEquals(keyPackage, engine.metadataKeyPackage)
        assertTrue((engine.metadataNow ?: 0uL) > 0uL)
        assertEquals(1, engine.metadataCalls)
        assertEquals(0, store.writes)
        assertEquals(0, api.gets)
        assertTrue(api.requests.isEmpty())
        assertEquals(DeviceTrustSnapshot(DeviceTrustAccepted(v1, 1uL), null), store.load())
    }

    @Test
    fun keyPackageMetadataRejectsMissingPendingAndCorruptTrustBeforeFfi() = runBlocking {
        val engine = FakeEngine()
        val api = FakeApi()
        val missingStore = FakeStore()
        val pending = DeviceTrustPending(DeviceTrustOperation.ADD, 1uL, 2uL, v2, listWire, linkWire)
        val pendingStore = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(v1, 1uL), pending))
        val wrongSubjectStore = FakeStore(
            DeviceTrustSnapshot(DeviceTrustAccepted(state(account, 1), 1uL), null),
        )
        val wrongVersionStore = FakeStore(
            DeviceTrustSnapshot(DeviceTrustAccepted(v1, 2uL), null),
        )

        assertTrue(
            runCatching {
                manager(missingStore, engine, api).keyPackageMetadata(signedIn(), device, "0011")
            }.exceptionOrNull() is DeviceTrustConflictException,
        )
        assertTrue(
            runCatching {
                manager(pendingStore, engine, api).keyPackageMetadata(signedIn(), device, "0011")
            }.exceptionOrNull() is DeviceTrustConflictException,
        )
        assertTrue(
            runCatching {
                manager(wrongSubjectStore, engine, api).keyPackageMetadata(signedIn(), device, "0011")
            }.exceptionOrNull() is DeviceTrustConflictException,
        )
        assertTrue(
            runCatching {
                manager(wrongVersionStore, engine, api).keyPackageMetadata(signedIn(), device, "0011")
            }.exceptionOrNull() is DeviceTrustConflictException,
        )
        assertEquals(0, engine.metadataCalls)
        assertEquals(0, missingStore.writes + pendingStore.writes + wrongSubjectStore.writes + wrongVersionStore.writes)
        assertEquals(0, api.gets)
        assertTrue(api.requests.isEmpty())
    }

    @Test
    fun keyPackageMetadataRejectsMalformedInputsWithFixedGenericErrorBeforeFfi() = runBlocking {
        val store = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(v1, 1uL), null))
        val engine = FakeEngine()
        val api = FakeApi()
        val manager = manager(store, engine, api)
        val invalid = listOf(
            Triple("nil device", "00000000-0000-0000-0000-000000000000", "0011"),
            Triple("uppercase device", account.uppercase(), "0011"),
            Triple("noncanonical device", device.removePrefix("3333"), "0011"),
            Triple("empty key package", device, ""),
            Triple("odd hex", device, "abc"),
            Triple("uppercase hex", device, "AA"),
            Triple("nonhex", device, "gg"),
            Triple("oversized hex", device, "00".repeat(16385)),
        )

        for ((_, expectedDeviceDevice, keyPackage) in invalid) {
            val failed = runCatching {
                manager.keyPackageMetadata(signedIn(), expectedDeviceDevice, keyPackage)
            }.exceptionOrNull()
            assertTrue(failed is DeviceTrustException)
            assertEquals("invalid key package", failed?.message)
        }
        assertEquals(0, engine.metadataCalls)
        assertEquals(0, store.writes)
        assertEquals(0, api.gets)
        assertTrue(api.requests.isEmpty())
    }

    @Test
    fun keyPackageMetadataRejectsWrongOrNoncanonicalNativeOutput() = runBlocking {
        val store = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(v1, 1uL), null))
        val engine = FakeEngine()
        val api = FakeApi()
        val manager = manager(store, engine, api)
        val valid = engine.metadataJson
        val ref = "ab".repeat(32)
        val invalid = listOf(
            valid.replace("\"user_id\":\"$subject\"", "\"user_id\":\"$account\""),
            valid.replace("\"device_id\":\"$device\"", "\"device_id\":\"$otherDevice\""),
            valid.replace("\"trust_version\":\"1\"", "\"trust_version\":\"2\""),
            valid.replace("\"trust_version\":\"1\"", "\"trust_version\":1"),
            valid.replace("\"trust_version\":\"1\"", "\"trust_version\":\"01\""),
            valid.replace("\"ref\":\"$ref\"", "\"ref\":\"${"AB".repeat(32)}\""),
            valid.replace("\"ref\":\"$ref\"", "\"ref\":\"${"ab".repeat(31)}\""),
            valid.replace("\"ciphersuite\":1", "\"ciphersuite\":2"),
            valid.replace("\"ciphersuite\":1", "\"ciphersuite\":\"1\""),
            valid.replace("\"not_before\":\"1700000000\"", "\"not_before\":\"-1\""),
            valid.replace("\"not_before\":\"1700000000\"", "\"not_before\":1700000000"),
            valid.replace(
                "\"not_before\":\"1700000000\"",
                "\"not_before\":\"18446744073709551616\"",
            ),
            valid.replace("\"not_after\":\"1900000000\"", "\"not_after\":\"01900000000\""),
            valid.replace("\"last_resort\":false", "\"last_resort\":\"false\""),
            valid.replace("\"last_resort\":false", "\"last_resort\":0"),
            valid.replace("}", ",\"extra\":true}"),
            valid.replace(",\"not_after\":\"1900000000\"", ""),
            " ".repeat(2049),
            valid + " ",
        )

        for (metadata in invalid) {
            engine.metadataJson = metadata
            val failed = runCatching {
                manager.keyPackageMetadata(signedIn(), device, "0011")
            }.exceptionOrNull()
            assertTrue("accepted native metadata: $metadata", failed is DeviceTrustException)
            assertEquals("invalid key package", failed?.message)
        }

        engine.metadataJson = valid
        engine.metadataFailure = IllegalStateException("native detail 0011")
        val nativeFailed = runCatching {
            manager.keyPackageMetadata(signedIn(), device, "0011")
        }.exceptionOrNull()
        assertTrue(nativeFailed is DeviceTrustException)
        assertEquals("invalid key package", nativeFailed?.message)

        assertEquals(0, store.writes)
        assertEquals(0, api.gets)
        assertTrue(api.requests.isEmpty())
    }

    @Test
    fun keyPackageMetadataRejectsSessionOrTrustChangesDuringNativeRead() = runBlocking {
        val store = FakeStore(DeviceTrustSnapshot(DeviceTrustAccepted(v1, 1uL), null))
        val engine = FakeEngine()
        val api = FakeApi()
        val manager = manager(store, engine, api)

        engine.onMetadata = { api.current = false }
        val sessionLost = runCatching {
            manager.keyPackageMetadata(signedIn(), device, "0011")
        }.exceptionOrNull()
        assertTrue(sessionLost is DeviceIdentityUnauthenticatedException)
        assertEquals(1, engine.metadataCalls)

        api.current = true
        val concurrentPending = DeviceTrustPending(DeviceTrustOperation.ADD, 1uL, 2uL, v2, listWire, linkWire)
        engine.onMetadata = {
            store.setSnapshot(DeviceTrustSnapshot(DeviceTrustAccepted(v1, 1uL), concurrentPending))
        }
        val trustChanged = runCatching {
            manager.keyPackageMetadata(signedIn(), device, "0011")
        }.exceptionOrNull()
        assertTrue(trustChanged is DeviceTrustConflictException)
        assertEquals(2, engine.metadataCalls)

        api.current = false
        engine.onMetadata = null
        val sessionRejected = runCatching {
            manager.keyPackageMetadata(signedIn(), device, "0011")
        }.exceptionOrNull()
        assertTrue(sessionRejected is DeviceIdentityUnauthenticatedException)
        assertEquals(2, engine.metadataCalls)
        assertEquals(concurrentPending, store.load().pending)
        assertEquals(0, store.writes)
        assertEquals(0, api.gets)
        assertTrue(api.requests.isEmpty())
    }
}
