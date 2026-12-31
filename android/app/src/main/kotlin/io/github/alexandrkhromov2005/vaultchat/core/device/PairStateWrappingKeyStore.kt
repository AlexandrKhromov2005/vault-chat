package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import java.io.File
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/**
 * Pair-state wrapping keys for one canonical pair scope. Keys are split across
 * three domain-separated files while sharing one derived journal database
 * identity.
 *
 * Callers must provide protected, no-backup directories. Provisioning must
 * complete before the journal database is created, and integration must
 * coordinate journal lifecycle/ownership locking. The wrapper does not create
 * the journal database. There is no cross-process atomic guarantee across the
 * three key files: if the database or any of its sidecars exists, a missing
 * key domain fails closed without generating a replacement.
 */
internal class PairStateWrappingKeyStore(
    root: File,
    journalRoot: File,
    server: String,
    account: String,
    device: String,
    peerAccount: String,
    peerDevice: String,
    room: String,
    group: String,
    private val cipher: SessionCipher,
    private val checkSession: () -> Unit = {},
    io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val scope: String = canonicalScope(server, account, device, peerAccount, peerDevice, room, group)

    /** The recovery caller supplies the protected canonical pair, not a filename/DB assertion. */
    internal fun requireScope(
        server: String, account: String, device: String,
        peerAccount: String, peerDevice: String, room: String, group: String,
    ) {
        if (scope != canonicalScope(server, account, device, peerAccount, peerDevice, room, group)) {
            throw PairStateOwnerLockException()
        }
    }

    /** Raw protected pair identity for the device-wide claim; file path is unchanged. */
    internal val journalScopeDigest: String = DeviceIdentityCrypto.sha256Hex(scope.encodeToByteArray())

    internal val journalDatabaseFile: File = File(
        journalRoot,
        "pair-state-v1-$journalScopeDigest.sqlite",
    )

    private val stateStore = KeyPackageWrappingKeyStore(
        root = root,
        scopeId = scope,
        journalDatabaseFile = journalDatabaseFile,
        cipher = cipher,
        checkSession = checkSession,
        io = io,
        domain = WrappingKeyDomain.PAIR_STATE,
    )

    private val outboxStore = KeyPackageWrappingKeyStore(
        root = root,
        scopeId = scope,
        journalDatabaseFile = journalDatabaseFile,
        cipher = cipher,
        checkSession = checkSession,
        io = io,
        domain = WrappingKeyDomain.PAIR_OUTBOX,
    )

    private val inboxStore = KeyPackageWrappingKeyStore(
        root = root,
        scopeId = scope,
        journalDatabaseFile = journalDatabaseFile,
        cipher = cipher,
        checkSession = checkSession,
        io = io,
        domain = WrappingKeyDomain.PAIR_INBOX,
    )

    /** The owner guard and key access share exactly the same session check. */
    internal fun requireActiveSession() = checkSession()

    /**
     * Loads or provisions all pair-state journal keys and passes temporary
     * views to synchronous [block] only after verifying they are distinct and
     * the session remains active. Each wrapper wipes its key when it returns.
     * Call only under [PairStateOwnerLock.withJournalKeys] before opening the
     * journal database; never retain or return a key array.
     */
    internal suspend fun <T> withJournalKeys(
        block: (stateKey: ByteArray, outboxKey: ByteArray, inboxKey: ByteArray) -> T,
    ): T = withJournalKeys(allowCreate = true, block = block)

    internal suspend fun <T> withJournalKeys(
        allowCreate: Boolean,
        block: (stateKey: ByteArray, outboxKey: ByteArray, inboxKey: ByteArray) -> T,
    ): T = stateStore.withKey(allowCreate) { stateKey ->
        outboxStore.withKey(allowCreate) { outboxKey ->
            inboxStore.withKey(allowCreate) { inboxKey ->
                if (
                    stateKey.contentEquals(outboxKey) ||
                    stateKey.contentEquals(inboxKey) ||
                    outboxKey.contentEquals(inboxKey)
                ) {
                    throw KeyPackageWrappingKeyException("pair-state journal keys are not distinct")
                }
                currentCoroutineContext().ensureActive()
                requireActiveSession()
                block(stateKey, outboxKey, inboxKey)
            }
        }
    }

    /**
     * Prerequisite only: caller holds existing owner/keys and authenticated
     * exact native pending row. Exercise existing-alias seal/open, discard
     * ciphertext; no database write or persisted accepted-state marker.
     */
    internal fun verifyHistoricalReceiptSeal(context: PairHistoricalAckContext, receipt: PairDeliveryAckReceipt, recipientKey: ByteArray) {
        if (context.pairScopeDigest != journalScopeDigest) throw PairStateOwnerLockException()
        requireExistingJournalFile(journalDatabaseFile)
        requireActiveSession()
        val sealed = PairHistoricalAckSeal.sealExisting(cipher, context, receipt, recipientKey)
        try {
            if (PairHistoricalAckSeal.openExisting(cipher, context, sealed, recipientKey) != receipt) throw PairStateOwnerLockException()
            requireActiveSession()
        } finally { sealed.fill(0) }
    }

    /** Owner/keys and exact authenticated pending row held by concrete writer.
     * Bounded envelope only, no authority or persisted state by itself. */
    internal fun sealHistoricalObservation(context: PairHistoricalAckContext, receipt: PairDeliveryAckReceipt, recipientKey: ByteArray): ByteArray {
        if (context.pairScopeDigest != journalScopeDigest) throw PairStateOwnerLockException()
        requireExistingJournalFile(journalDatabaseFile)
        requireActiveSession()
        val sealed = PairHistoricalAckSeal.sealExisting(cipher, context, receipt, recipientKey)
        try { requireActiveSession(); return sealed } catch (e: Throwable) { sealed.fill(0); throw e }
    }

    /** Existing-only local history integrity; no current server status proof. */
    internal fun openHistoricalObservation(context: PairHistoricalAckContext, sealed: ByteArray, recipientKey: ByteArray): PairDeliveryAckReceipt {
        if (context.pairScopeDigest != journalScopeDigest) throw PairStateOwnerLockException()
        requireExistingJournalFile(journalDatabaseFile)
        requireActiveSession()
        val receipt = PairHistoricalAckSeal.openExisting(cipher, context, sealed, recipientKey)
        requireActiveSession()
        return receipt
    }

    /** Provisions all pair-state key domains, failing closed if any is missing with an existing journal. */
    suspend fun ensureProvisioned() {
        stateStore.withKey { Unit }
        outboxStore.withKey { Unit }
        inboxStore.withKey { Unit }
    }

    /** Verifies all domains, then provides a temporary copy of the state key. */
    suspend fun <T> withStateKey(block: suspend (ByteArray) -> T): T {
        ensureProvisioned()
        return stateStore.withKey(block)
    }

    /** Verifies all domains, then provides a temporary copy of the outbox key. */
    suspend fun <T> withOutboxKey(block: suspend (ByteArray) -> T): T {
        ensureProvisioned()
        return outboxStore.withKey(block)
    }

    /** Verifies all domains, then provides a temporary copy of the inbox key. */
    suspend fun <T> withInboxKey(block: suspend (ByteArray) -> T): T {
        ensureProvisioned()
        return inboxStore.withKey(block)
    }

    private companion object {
        const val SCOPE_SEPARATOR = "|"

        fun canonicalScope(
            server: String, account: String, device: String,
            peerAccount: String, peerDevice: String, room: String, group: String,
        ): String {
            val local = KeyPackageJournalStorage.scopeId(server, account, device)
            val peer = DeviceIdentityCrypto.requireCanonicalUuid(peerAccount, "peer account")
            val peerEndpoint = DeviceIdentityCrypto.requireCanonicalUuid(peerDevice, "peer device")
            require(account != peer && device != peerEndpoint) { "peer account and device must differ from local account and device" }
            return listOf(
                local, peer, peerEndpoint, DeviceIdentityCrypto.requireCanonicalUuid(room, "room"),
                DeviceIdentityCrypto.requireCanonicalUuid(group, "group"),
            ).joinToString(SCOPE_SEPARATOR)
        }
    }
}
