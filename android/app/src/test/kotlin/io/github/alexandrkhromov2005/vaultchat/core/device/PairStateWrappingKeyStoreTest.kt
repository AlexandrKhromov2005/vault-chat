package io.github.alexandrkhromov2005.vaultchat.core.device

import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.SQLiteMode

@RunWith(SharedNativeRobolectricTestRunner::class)
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class PairStateWrappingKeyStoreTest {
    private val dir = Files.createTempDirectory("vault-pair-wrapping").toFile()
    private val server = "https://vault.example"
    private val account = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val device = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val peerAccount = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    private val peerDevice = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    private val room = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
    private val group = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    private val stateDomain = "vault-pair-state-wrapping-v1"
    private val outboxDomain = "vault-pair-outbox-wrapping-v1"
    private val inboxDomain = "vault-pair-inbox-wrapping-v1"
    private val legacyDomain = "vault-key-package-wrapping-v1"
    private val legacyScope = KeyPackageJournalStorage.scopeId(server, account, device)
    private val pairScope = "$legacyScope|$peerAccount|$peerDevice|$room|$group"
    private val cipher = SyntheticJceCipher()

    private fun expectedFile(aadDomain: String, scope: String = pairScope): String =
        DeviceIdentityCrypto.sha256Hex("$aadDomain:$scope".encodeToByteArray())

    private fun wrapper(
        root: File = File(dir, "keys"),
        journalRoot: File = File(dir, "journal"),
        server: String = this.server,
        account: String = this.account,
        device: String = this.device,
        peerAccount: String = this.peerAccount,
        peerDevice: String = this.peerDevice,
        room: String = this.room,
        group: String = this.group,
        checkSession: () -> Unit = {},
    ) = PairStateWrappingKeyStore(
        root, journalRoot, server, account, device, peerAccount, peerDevice,
        room, group, cipher, checkSession,
    )

    private fun rejects(block: () -> Unit) {
        try {
            block()
            fail("expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
        }
    }

    private suspend fun rejectsAuth(block: suspend () -> Unit) {
        try {
            block()
            fail("expected DeviceIdentityUnauthenticatedException")
        } catch (_: DeviceIdentityUnauthenticatedException) {
        }
    }

    private suspend fun rejectsUnavailable(block: suspend () -> Unit) {
        try {
            block()
            fail("expected KeyPackageWrappingKeyException")
        } catch (_: KeyPackageWrappingKeyException) {
        }
    }

    private suspend fun expectBlocked(store: PairStateWrappingKeyStore) {
        rejectsUnavailable { store.ensureProvisioned() }
        rejectsUnavailable { store.withStateKey { fail("state callback must not run") } }
        rejectsUnavailable { store.withOutboxKey { fail("outbox callback must not run") } }
        rejectsUnavailable { store.withInboxKey { fail("inbox callback must not run") } }
    }

    @After fun cleanup() { dir.deleteRecursively() }

    @Test fun provisionsThreeEncryptedDomainKeysWithoutJournal() = runBlocking {
        val store = wrapper()
        store.ensureProvisioned()
        val expected = mapOf(
            stateDomain to expectedFile(stateDomain),
            outboxDomain to expectedFile(outboxDomain),
            inboxDomain to expectedFile(inboxDomain),
        )
        val keyRoot = File(dir, "keys")
        assertEquals(expected.values.toSet(), keyRoot.list()!!.filterNot { it.startsWith(".") }.toSet())
        expected.values.forEach {
            val file = File(keyRoot, it)
            assertTrue(file.isFile && file.length() > KEY_PACKAGE_WRAPPING_KEY_BYTES)
        }
        assertFalse(store.journalDatabaseFile.exists())
        assertFalse(File(dir, "journal").exists())

        var stateRef = ByteArray(0)
        var state = ByteArray(0)
        store.withStateKey { stateRef = it; state = it.copyOf() }
        var outboxRef = ByteArray(0)
        var outbox = ByteArray(0)
        store.withOutboxKey { outboxRef = it; outbox = it.copyOf() }
        var inboxRef = ByteArray(0)
        var inbox = ByteArray(0)
        store.withInboxKey { inboxRef = it; inbox = it.copyOf() }

        listOf(stateRef, outboxRef, inboxRef).forEach { assertTrue(it.all { b -> b == 0.toByte() }) }
        val keys = mapOf(stateDomain to state, outboxDomain to outbox, inboxDomain to inbox)
        keys.values.forEach { key ->
            assertEquals(KEY_PACKAGE_WRAPPING_KEY_BYTES, key.size)
            assertTrue(key.any { it != 0.toByte() })
        }
        assertEquals(3, keys.values.map { it.toList() }.toSet().size)
        val ciphertexts = expected.mapValues { (_, name) -> File(keyRoot, name).readBytes() }
        keys.forEach { (domain, key) ->
            assertArrayEquals(key, cipher.decrypt(ciphertexts.getValue(domain), "$domain:$pairScope".encodeToByteArray()))
        }

        assertEquals(3, cipher.encryptCalls)
        val reopened = wrapper()
        reopened.withStateKey { assertArrayEquals(state, it) }
        reopened.withOutboxKey { assertArrayEquals(outbox, it) }
        reopened.withInboxKey { assertArrayEquals(inbox, it) }
        expected.forEach { (domain, name) -> assertArrayEquals(ciphertexts.getValue(domain), File(keyRoot, name).readBytes()) }
        assertEquals(3, cipher.encryptCalls)
        assertFalse(reopened.journalDatabaseFile.exists())
    }

    @Test fun failsClosedOnDomainAndScopeCiphertextSubstitution() = runBlocking {
        val root = File(dir, "substitute-keys")
        val store = wrapper(root, File(dir, "substitute-journal"))
        store.ensureProvisioned()
        val stateFile = File(root, expectedFile(stateDomain))
        val inboxFile = File(root, expectedFile(inboxDomain))
        val stateBytes = stateFile.readBytes()
        inboxFile.writeBytes(stateBytes)
        val beforeEncrypt = cipher.encryptCalls
        var called = false
        rejectsUnavailable { store.withInboxKey { called = true } }
        assertFalse(called)
        assertArrayEquals(stateBytes, inboxFile.readBytes())
        assertEquals(beforeEncrypt, cipher.encryptCalls)

        val crossRoot = File(dir, "cross-keys")
        val crossJournal = File(dir, "cross-journal")
        val otherPeerDevice = "99999999-9999-4999-8999-999999999999"
        val otherScope = "$legacyScope|$peerAccount|$otherPeerDevice|$room|$group"
        val target = wrapper(crossRoot, crossJournal)
        target.ensureProvisioned()
        val other = wrapper(crossRoot, crossJournal, peerDevice = otherPeerDevice)
        other.ensureProvisioned()
        assertNotEquals(target.journalDatabaseFile.name, other.journalDatabaseFile.name)
        val targetState = File(crossRoot, expectedFile(stateDomain))
        val otherState = File(crossRoot, expectedFile(stateDomain, otherScope))
        assertNotEquals(targetState.name, otherState.name)
        val otherBytes = otherState.readBytes()
        targetState.writeBytes(otherBytes)
        val crossEncrypt = cipher.encryptCalls
        var crossCalled = false
        rejectsUnavailable { target.withStateKey { crossCalled = true } }
        assertFalse(crossCalled)
        assertArrayEquals(otherBytes, targetState.readBytes())
        assertArrayEquals(otherBytes, otherState.readBytes())
        assertEquals(crossEncrypt, cipher.encryptCalls)
    }

    @Test fun allowsPartialBundleBeforeJournalButBlocksAllDomainsAfter() = runBlocking {
        val partialRoot = File(dir, "partial-keys")
        val partial = wrapper(partialRoot, File(dir, "partial-journal"))
        partial.ensureProvisioned()
        val stateFile = File(partialRoot, expectedFile(stateDomain))
        val outboxFile = File(partialRoot, expectedFile(outboxDomain))
        val inboxFile = File(partialRoot, expectedFile(inboxDomain))
        val inboxBytes = inboxFile.readBytes()
        assertTrue(stateFile.delete() && outboxFile.delete())
        val beforePartial = cipher.encryptCalls
        partial.ensureProvisioned()
        assertTrue(stateFile.isFile && outboxFile.isFile)
        assertArrayEquals(inboxBytes, inboxFile.readBytes())
        assertEquals(beforePartial + 2, cipher.encryptCalls)
        assertFalse(partial.journalDatabaseFile.exists())

        for (artifact in listOf("", "-journal", "-wal", "-shm")) {
            for (missingDomain in listOf(stateDomain, outboxDomain, inboxDomain)) {
                val caseRoot = File(dir, "blocked-${artifact.ifEmpty { "main" }}-$missingDomain")
                val keyRoot = File(caseRoot, "keys")
                val store = wrapper(keyRoot, File(caseRoot, "journal"))
                store.ensureProvisioned()
                val files = listOf(stateDomain, outboxDomain, inboxDomain).map { File(keyRoot, expectedFile(it)) }
                val missing = File(keyRoot, expectedFile(missingDomain))
                assertTrue(missing.delete())
                val intact = files.filter { it.isFile }.associateWith { it.readBytes() }
                val marker = File(store.journalDatabaseFile.path + artifact)
                assertTrue(marker.parentFile.mkdirs() || marker.parentFile.isDirectory)
                assertTrue(marker.createNewFile())
                val beforeBlocked = cipher.encryptCalls
                expectBlocked(store)
                assertFalse(missing.exists())
                intact.forEach { (file, bytes) -> assertArrayEquals(bytes, file.readBytes()) }
                assertTrue(marker.exists())
                assertEquals(beforeBlocked, cipher.encryptCalls)
            }
        }
    }

    @Test fun rejectsInvalidIdentifiersAndUnauthenticatedCallbacks() = runBlocking {
        val nil = "00000000-0000-0000-0000-000000000000"
        val invalid = listOf<() -> PairStateWrappingKeyStore>(
            { wrapper(server = "") },
            { wrapper(account = nil) },
            { wrapper(account = account.uppercase()) },
            { wrapper(device = nil) },
            { wrapper(device = device.uppercase()) },
            { wrapper(peerAccount = nil) },
            { wrapper(peerAccount = peerAccount.uppercase()) },
            { wrapper(peerDevice = nil) },
            { wrapper(peerDevice = peerDevice.uppercase()) },
            { wrapper(room = nil) },
            { wrapper(room = room.uppercase()) },
            { wrapper(group = nil) },
            { wrapper(group = group.uppercase()) },
        )
        invalid.forEach { rejects { it() } }
        rejects { wrapper(peerAccount = account) }
        rejects { wrapper(peerDevice = device) }

        val sessionKeys = File(dir, "session-keys")
        val sessionJournal = File(dir, "session-journal")
        var beforeRan = false
        val denied = wrapper(sessionKeys, sessionJournal, checkSession = {
            throw DeviceIdentityUnauthenticatedException()
        })
        rejectsAuth { denied.withStateKey { beforeRan = true } }
        assertFalse(beforeRan)
        assertFalse(File(sessionKeys, expectedFile(stateDomain)).exists())
        assertFalse(denied.journalDatabaseFile.exists())

        var failAfter = false
        val guarded = wrapper(sessionKeys, sessionJournal, checkSession = {
            if (failAfter) throw DeviceIdentityUnauthenticatedException()
        })
        guarded.ensureProvisioned()
        var observed: ByteArray? = null
        var afterRan = false
        rejectsAuth {
            guarded.withStateKey { key ->
                assertTrue(key.any { it != 0.toByte() })
                observed = key
                afterRan = true
                failAfter = true
                "never returned"
            }
        }
        assertTrue(afterRan)
        assertTrue(observed!!.all { it == 0.toByte() })
    }

    @Test fun preservesLegacyKeyPackageDomainAndSeparatesAllDomains() = runBlocking {
        val root = File(dir, "domain-keys")
        val db = File(File(dir, "domain-journal"), "pair-state.sqlite")
        val legacy = KeyPackageWrappingKeyStore(root, legacyScope, db, cipher)
        val aad = "$legacyDomain:$legacyScope".encodeToByteArray()
        assertEquals(expectedFile(legacyDomain, legacyScope), legacy.file.name)
        var legacyRef = ByteArray(0)
        var first = ByteArray(0)
        legacy.withKey { legacyRef = it; first = it.copyOf() }
        assertTrue(legacyRef.all { it == 0.toByte() })
        assertEquals(KEY_PACKAGE_WRAPPING_KEY_BYTES, first.size)
        val ciphertext = legacy.file.readBytes()
        assertArrayEquals(first, cipher.decrypt(ciphertext, aad))

        val reopened = KeyPackageWrappingKeyStore(root, legacyScope, db, cipher)
        var second = ByteArray(0)
        reopened.withKey { second = it.copyOf() }
        assertArrayEquals(first, second)
        assertArrayEquals(ciphertext, legacy.file.readBytes())
        assertEquals(1, cipher.encryptCalls)

        val domains = listOf(
            legacyDomain to WrappingKeyDomain.KEY_PACKAGE,
            stateDomain to WrappingKeyDomain.PAIR_STATE,
            outboxDomain to WrappingKeyDomain.PAIR_OUTBOX,
            inboxDomain to WrappingKeyDomain.PAIR_INBOX,
        )
        val stores = domains.map { (_, domain) ->
            KeyPackageWrappingKeyStore(root, legacyScope, db, cipher, domain = domain)
        }
        val names = domains.map { (aadDomain, _) -> expectedFile(aadDomain, legacyScope) }.toSet()
        assertEquals(names, stores.map { it.file.name }.toSet())
        assertEquals(4, names.size)
        stores.forEach { store -> store.withKey { key -> assertTrue(key.any { it != 0.toByte() }) } }
        assertEquals(names, root.list()!!.filterNot { it.startsWith(".") }.toSet())
        assertFalse(db.exists())
    }
}
