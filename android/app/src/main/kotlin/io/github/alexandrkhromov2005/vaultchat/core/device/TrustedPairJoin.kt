package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import uniffi.vault_e2ee.PairSession
import uniffi.vault_e2ee.PairSessionException
import uniffi.vault_e2ee.joinPairSession
import uniffi.vault_e2ee.joinRoomBoundPairSession

private const val MAX_PAIR_WELCOME_BYTES = 64 * 1024
private const val MAX_PAIR_RATCHET_TREE_BYTES = 128 * 1024
private const val MAX_PAIR_AAD_BYTES = 1024
private const val MAX_PAIR_CIPHERTEXT_BYTES = 64 * 1024
private const val MAX_PAIR_ENVELOPE_BYTES = 64 * 1024
private const val MAX_PAIR_PLAINTEXT_BYTES = 16 * 1024

internal class TrustedPairJoinException : Exception("trusted pair operation rejected")

internal data class TrustedPairRoomBoundContext(
    val roomId: String,
    val groupId: String,
    val epoch: ULong,
    val selfDeviceId: String,
)

internal fun requireRoomBoundContext(
    session: PairSession,
    selfStateJson: String,
    peerStateJson: String,
    expectedRoomId: String,
    expectedGroupId: String,
    expectedSelfDeviceId: String,
    reject: () -> Nothing,
) {
    val context = try {
        session.roomBoundContext(selfStateJson, peerStateJson)
    } catch (_: PairSessionException) {
        reject()
    }
    if (context.roomId != expectedRoomId ||
        context.groupId != expectedGroupId ||
        context.selfDeviceId != expectedSelfDeviceId
    ) {
        reject()
    }
}

/**
 * One locally issued, journal-backed MLS receiver join. The native session is
 * in-memory only: this step does not persist group state or make the ratchet
 * restart-safe. The journal consumes the exact sealed KeyPackage before the
 * native join, so a failed join leaves an immutable tombstone.
 */
internal class TrustedPairJoinManager(
    private val server: String,
    private val accountId: String,
    private val peerUserId: String,
    private val capturedSession: SessionState.SignedIn,
    private val identityStore: EncryptedFileDeviceIdentityStore,
    private val ownTrust: DeviceTrustManager,
    private val peerTrust: DeviceTrustManager,
    private val journalForDevice: (String) -> KeyPackageJournal,
    private val wrappingKeyStoreForDevice: (String, File) -> KeyPackageWrappingKeyStore,
    private val checkSession: () -> Unit,
) {
    init {
        DeviceIdentityCrypto.requireCanonicalServer(server)
        DeviceIdentityCrypto.requireCanonicalUuid(accountId, "account ID")
        DeviceIdentityCrypto.requireCanonicalUuid(peerUserId, "peer user ID")
        if (peerUserId == accountId) {
            throw DeviceIdentityMismatchException("pair peer must be a distinct account")
        }
        if (capturedSession.server.toString() != server || capturedSession.userId != accountId) {
            throw DeviceIdentityUnauthenticatedException()
        }
    }

    suspend fun join(
        peerDeviceId: String,
        groupId: String,
        ref: String,
        welcome: ByteArray,
        ratchetTree: ByteArray,
    ): TrustedPairReceiver = joinInternal(
        roomBound = false,
        roomId = null,
        peerDeviceId = peerDeviceId,
        groupId = groupId,
        ref = ref,
        welcome = welcome,
        ratchetTree = ratchetTree,
    )

    suspend fun joinRoomBound(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
        ref: String,
        welcome: ByteArray,
        ratchetTree: ByteArray,
    ): TrustedPairReceiver = joinInternal(
        roomBound = true,
        roomId = roomId,
        peerDeviceId = peerDeviceId,
        groupId = groupId,
        ref = ref,
        welcome = welcome,
        ratchetTree = ratchetTree,
    )

    @Suppress("LongParameterList")
    private suspend fun joinInternal(
        roomBound: Boolean,
        roomId: String?,
        peerDeviceId: String,
        groupId: String,
        ref: String,
        welcome: ByteArray,
        ratchetTree: ByteArray,
    ): TrustedPairReceiver {
        val boundRoomId: String?
        if (roomBound) {
            val canonicalRoomId = roomId ?: throw TrustedPairJoinException()
            DeviceIdentityCrypto.requireCanonicalUuid(canonicalRoomId, "room ID")
            DeviceIdentityCrypto.requireCanonicalUuid(peerDeviceId, "peer device ID")
            DeviceIdentityCrypto.requireCanonicalUuid(groupId, "group ID")
            boundRoomId = canonicalRoomId
        } else {
            DeviceIdentityCrypto.requireCanonicalUuid(peerDeviceId, "peer device ID")
            DeviceIdentityCrypto.requireCanonicalUuid(groupId, "group ID")
            boundRoomId = null
        }
        requireCanonicalReference(ref)
        requireBounded(welcome, MAX_PAIR_WELCOME_BYTES, "welcome")
        requireBounded(ratchetTree, MAX_PAIR_RATCHET_TREE_BYTES, "ratchet tree")
        val welcomeCopy = welcome.copyOf()
        val treeCopy = ratchetTree.copyOf()

        try {
            checkSession()
            val identity = identityStore.load() ?: throw DeviceIdentityMissingException()
            checkOwnIdentity(identity)
            checkSession()
            val own = ownTrust.status(capturedSession)
            val peer = peerTrust.status(capturedSession)
            val ownAccepted = validateAcceptedSnapshot(own, accountId)
            val peerAccepted = validateAcceptedSnapshot(peer, peerUserId)
            val version = ownAccepted.version.toLong()
            checkSession()
            requireExactState(identity, own, peer)

            val scope = deviceIdentityStorageId(server, accountId).hexToByteArray()
            if (scope.size != 32 || scope.all { it == 0.toByte() }) throw TrustedPairJoinException()
            val journal = journalForDevice(identity.deviceId)
            if (journal.scopeId != KeyPackageJournalStorage.scopeId(server, accountId, identity.deviceId)) {
                throw TrustedPairJoinException()
            }
            val wrappingKeys = wrappingKeyStoreForDevice(identity.deviceId, journal.databaseFile)

            // Confirm a live pending row before withKey so a missing/corrupt
            // journal can never cause a replacement wrapping key to be issued.
            requireExactState(identity, own, peer)
            val pendingWire = journal.readPendingWire(ref, version)
            if (pendingWire == null) throw TrustedPairJoinException()
            pendingWire.fill(0)
            requireExactState(identity, own, peer)
            checkSession()

            var joined: PairSession? = null
            try {
                wrappingKeys.withKey { wrappingKey ->
                    requireExactState(identity, own, peer)
                    checkSession()
                    val sealed = journal.takeForWelcome(ref, version)
                    try {
                        requireExactState(identity, own, peer)
                        checkSession()
                        val session = try {
                            if (boundRoomId != null) {
                                joinRoomBoundPairSession(
                                    ownAccepted.stateJson,
                                    accountId,
                                    identity.deviceId,
                                    peerAccepted.stateJson,
                                    peerUserId,
                                    peerDeviceId,
                                    groupId,
                                    boundRoomId,
                                    sealed,
                                    wrappingKey,
                                    scope,
                                    ref,
                                    welcomeCopy,
                                    treeCopy,
                                )
                            } else {
                                joinPairSession(
                                    ownAccepted.stateJson,
                                    accountId,
                                    identity.deviceId,
                                    peerAccepted.stateJson,
                                    peerUserId,
                                    peerDeviceId,
                                    groupId,
                                    sealed,
                                    wrappingKey,
                                    scope,
                                    ref,
                                    welcomeCopy,
                                    treeCopy,
                                )
                            }
                        } catch (_: PairSessionException) {
                            throw TrustedPairJoinException()
                        }
                        joined = session
                        try {
                            requireExactState(identity, own, peer)
                            checkSession()
                        } catch (e: Throwable) {
                            joined = null
                            destroyQuietly(session)
                            throw e
                        }
                    } finally {
                        sealed.fill(0)
                    }
                }
            } catch (e: Throwable) {
                joined?.let {
                    joined = null
                    destroyQuietly(it)
                }
                throw e
            }

            val session = joined ?: throw TrustedPairJoinException()
            try {
                requireExactState(identity, own, peer)
                checkSession()
                if (boundRoomId != null) {
                    requireRoomBoundContext(
                        session = session,
                        selfStateJson = ownAccepted.stateJson,
                        peerStateJson = peerAccepted.stateJson,
                        expectedRoomId = boundRoomId,
                        expectedGroupId = groupId,
                        expectedSelfDeviceId = identity.deviceId,
                        reject = { throw TrustedPairJoinException() },
                    )
                    requireExactState(identity, own, peer)
                    checkSession()
                }
                val receiver = TrustedPairReceiver(
                    native = session,
                    selfStateJson = ownAccepted.stateJson,
                    peerStateJson = peerAccepted.stateJson,
                    checkState = { requireExactState(identity, own, peer) },
                    sendNative = { aad, plaintext ->
                        identityStore.sendMlsPair(
                            identity, session, ownAccepted.stateJson, peerAccepted.stateJson,
                            aad, plaintext, checkSession,
                        )
                    },
                    sendEnvelopeNative = { clientMessageId, plaintext ->
                        identityStore.sendMlsPairEnvelope(
                            identity, session, ownAccepted.stateJson, peerAccepted.stateJson,
                            clientMessageId, plaintext, checkSession,
                        )
                    },
                    roomBound = boundRoomId != null,
                )
                joined = null
                return receiver
            } catch (e: Throwable) {
                destroyQuietly(session)
                throw e
            }
        } finally {
            welcomeCopy.fill(0)
            treeCopy.fill(0)
        }
    }

    internal suspend fun requireExactState(
        identity: DeviceIdentityMetadata,
        own: DeviceTrustSnapshot,
        peer: DeviceTrustSnapshot,
    ) {
        checkSession()
        val current = identityStore.load() ?: throw DeviceIdentityMismatchException()
        if (current != identity) throw DeviceIdentityMismatchException()
        checkOwnIdentity(current)
        checkSession()
        if (ownTrust.status(capturedSession) != own || peerTrust.status(capturedSession) != peer) {
            throw DeviceTrustConflictException()
        }
        checkSession()
    }

    private fun checkOwnIdentity(identity: DeviceIdentityMetadata) {
        if (identity.server != server ||
            identity.userId != accountId ||
            identity.state != DeviceIdentityState.REGISTERED
        ) {
            throw DeviceIdentityMismatchException()
        }
    }

    private fun validateAcceptedSnapshot(
        snapshot: DeviceTrustSnapshot,
        expectedUserId: String,
    ): DeviceTrustAccepted {
        if (snapshot.pending != null) throw DeviceTrustConflictException()
        val accepted = snapshot.accepted ?: throw DeviceTrustConflictException()
        val version = accepted.version
        if (version == 0uL || version > Long.MAX_VALUE.toULong()) {
            throw DeviceTrustConflictException()
        }
        if (accepted.stateJson.length !in 1..DEVICE_TRUST_MAX_JSON_BYTES) {
            throw DeviceTrustConflictException()
        }
        val fields = try {
            Json.parseToJsonElement(accepted.stateJson).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            throw DeviceTrustConflictException()
        }
        val user = fields["user_id"] as? JsonPrimitive
        if (user == null || !user.isString || user.content != expectedUserId) {
            throw DeviceTrustConflictException()
        }
        val stateVersion = fields["version"] as? JsonPrimitive
        if (stateVersion == null || stateVersion.isString || stateVersion.content != version.toString()) {
            throw DeviceTrustConflictException()
        }
        return accepted
    }

    private fun requireCanonicalReference(ref: String) {
        if (ref.length != 64 || ref.all { it == '0' } ||
            ref.any { it !in '0'..'9' && it !in 'a'..'f' }
        ) {
            throw TrustedPairJoinException()
        }
    }

    private fun requireBounded(bytes: ByteArray, max: Int, field: String) {
        if (bytes.isEmpty() || bytes.size > max) {
            throw IllegalArgumentException("invalid $field")
        }
    }

    private fun destroyQuietly(session: PairSession) {
        runCatching { session.destroy() }
    }
}

internal class TrustedPairReceiver internal constructor(
    private val native: PairSession,
    private val selfStateJson: String,
    private val peerStateJson: String,
    private val checkState: suspend () -> Unit,
    private val sendNative: suspend (ByteArray, ByteArray) -> ByteArray,
    private val sendEnvelopeNative: suspend (String, ByteArray) -> ByteArray,
    private val roomBound: Boolean,
) {
    private val mutex = Mutex()
    private var closed = false

    suspend fun roomBoundContext(): TrustedPairRoomBoundContext =
        mutex.withLock {
            if (closed || !roomBound) throw TrustedPairJoinException()
            try {
                checkState()
            } catch (e: Throwable) {
                destroyLocked()
                throw e
            }
            val context = try {
                native.roomBoundContext(selfStateJson, peerStateJson)
            } catch (_: PairSessionException) {
                throw TrustedPairJoinException()
            }
            try {
                checkState()
            } catch (e: Throwable) {
                destroyLocked()
                throw e
            }
            TrustedPairRoomBoundContext(
                roomId = context.roomId,
                groupId = context.groupId,
                epoch = context.epoch,
                selfDeviceId = context.selfDeviceId,
            )
        }

    suspend fun decrypt(aad: ByteArray, ciphertext: ByteArray): ByteArray {
        if (aad.isEmpty() || aad.size > MAX_PAIR_AAD_BYTES ||
            ciphertext.isEmpty() || ciphertext.size > MAX_PAIR_CIPHERTEXT_BYTES
        ) {
            throw TrustedPairJoinException()
        }
        val aadCopy = aad.copyOf()
        val ciphertextCopy = ciphertext.copyOf()
        try {
            return mutex.withLock {
                if (closed) throw TrustedPairJoinException()
                try {
                    checkState()
                } catch (e: Throwable) {
                    destroyLocked()
                    throw e
                }
                val plaintext = try {
                    native.decrypt(selfStateJson, peerStateJson, aadCopy, ciphertextCopy)
                } catch (_: PairSessionException) {
                    throw TrustedPairJoinException()
                }
                try {
                    checkState()
                } catch (e: Throwable) {
                    plaintext.fill(0)
                    destroyLocked()
                    throw e
                }
                plaintext
            }
        } finally {
            aadCopy.fill(0)
            ciphertextCopy.fill(0)
        }
    }

    suspend fun send(aad: ByteArray, plaintext: ByteArray): ByteArray {
        if (aad.isEmpty() || aad.size > MAX_PAIR_AAD_BYTES ||
            plaintext.isEmpty() || plaintext.size > MAX_PAIR_PLAINTEXT_BYTES
        ) throw TrustedPairJoinException()
        val aadCopy = aad.copyOf()
        val plaintextCopy = plaintext.copyOf()
        try {
            return mutex.withLock {
                if (closed) throw TrustedPairJoinException()
                var ciphertext: ByteArray? = null
                try {
                    checkState()
                    val result = sendNative(aadCopy, plaintextCopy)
                    ciphertext = result
                    checkState()
                    ciphertext = null
                    result
                } catch (e: Throwable) {
                    ciphertext?.fill(0)
                    destroyLocked()
                    if (e is PairSessionException) throw TrustedPairJoinException()
                    throw e
                }
            }
        } finally {
            aadCopy.fill(0)
            plaintextCopy.fill(0)
        }
    }

    suspend fun sendEnvelope(clientMessageId: String, plaintext: ByteArray): ByteArray {
        if (!DeviceIdentityCrypto.isCanonicalUuid(clientMessageId) ||
            plaintext.isEmpty() || plaintext.size > MAX_PAIR_PLAINTEXT_BYTES
        ) throw TrustedPairJoinException()
        val plaintextCopy = plaintext.copyOf()
        try {
            return mutex.withLock {
                if (closed || !roomBound) throw TrustedPairJoinException()
                var envelope: ByteArray? = null
                try {
                    checkState()
                    val result = sendEnvelopeNative(clientMessageId, plaintextCopy)
                    envelope = result
                    checkState()
                    envelope = null
                    result
                } catch (e: Throwable) {
                    envelope?.fill(0)
                    destroyLocked()
                    if (e is PairSessionException) throw TrustedPairJoinException()
                    throw e
                }
            }
        } finally {
            plaintextCopy.fill(0)
        }
    }

    suspend fun decryptEnvelope(expectedClientMessageId: String, envelope: ByteArray): ByteArray {
        if (!DeviceIdentityCrypto.isCanonicalUuid(expectedClientMessageId) ||
            envelope.isEmpty() || envelope.size > MAX_PAIR_ENVELOPE_BYTES
        ) throw TrustedPairJoinException()
        val envelopeCopy = envelope.copyOf()
        try {
            return mutex.withLock {
                if (closed || !roomBound) throw TrustedPairJoinException()
                try {
                    checkState()
                } catch (e: Throwable) {
                    destroyLocked()
                    throw e
                }
                val plaintext = try {
                    native.decryptEnvelope(
                        selfStateJson,
                        peerStateJson,
                        expectedClientMessageId,
                        envelopeCopy,
                    )
                } catch (_: PairSessionException) {
                    throw TrustedPairJoinException()
                }
                try {
                    checkState()
                } catch (e: Throwable) {
                    plaintext.fill(0)
                    destroyLocked()
                    throw e
                }
                plaintext
            }
        } finally {
            envelopeCopy.fill(0)
        }
    }

    suspend fun close() {
        mutex.withLock { destroyLocked() }
    }

    private fun destroyLocked() {
        if (!closed) {
            closed = true
            native.destroy()
        }
    }
}

internal fun trustedPairJoinForSession(
    context: Context,
    sessions: SessionManager,
    session: SessionState.SignedIn,
    peerUserId: String,
): TrustedPairJoinManager {
    val server = DeviceIdentityCrypto.requireCanonicalServer(session.server.toString())
    val account = DeviceIdentityCrypto.requireCanonicalUuid(session.userId, "user ID")
    val peer = DeviceIdentityCrypto.requireCanonicalUuid(peerUserId, "peer user ID")
    if (peer == account) {
        throw DeviceIdentityMismatchException("pair peer must be a distinct account")
    }
    val api = SessionTrustApi(sessions, session)
    val checkSession = { api.assertCurrentSession(session) }
    return TrustedPairJoinManager(
        server = server,
        accountId = account,
        peerUserId = peer,
        capturedSession = session,
        identityStore = DeviceIdentityStorage.forAccount(context, server, account),
        ownTrust = trustForSession(context, sessions, session, account),
        peerTrust = trustForSession(context, sessions, session, peer),
        journalForDevice = { deviceId ->
            KeyPackageJournalStorage.open(
                context = context,
                server = server,
                account = account,
                deviceId = deviceId,
                checkSession = checkSession,
            )
        },
        wrappingKeyStoreForDevice = { deviceId, journalDatabaseFile ->
            DeviceIdentityStorage.keyPackageWrappingKeyStore(
                context = context,
                server = server,
                userId = account,
                deviceId = deviceId,
                journalDatabaseFile = journalDatabaseFile,
                checkSession = checkSession,
            )
        },
        checkSession = checkSession,
    )
}
