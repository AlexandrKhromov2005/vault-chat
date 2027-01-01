package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import io.github.alexandrkhromov2005.vaultchat.core.session.UnreadableSessionException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.UUID
import javax.crypto.AEADBadTagException
import uniffi.vault_e2ee.IssuedKeyPackageRecord
import uniffi.vault_e2ee.KeyPackageSigner
import uniffi.vault_e2ee.PairJournalOwnerDelivery
import uniffi.vault_e2ee.PairSession
import uniffi.vault_e2ee.PairSessionException
import uniffi.vault_e2ee.PairSessionCreateResult
import uniffi.vault_e2ee.PairSessionSigner
import uniffi.vault_e2ee.authenticateRoomBoundPairJournalOwner
import uniffi.vault_e2ee.createPairSession
import uniffi.vault_e2ee.createRoomBoundPairSession
import uniffi.vault_e2ee.issueSealedKeyPackage
import uniffi.vault_e2ee.prepareRoomBoundPairJournalOwner

enum class DeviceIdentityState(val wireValue: String) {
    LOCAL("local"),
    REGISTERED("registered"),
    REVOCATION_PENDING("revocation_pending");

    companion object {
        internal fun fromWire(value: String): DeviceIdentityState? =
            entries.firstOrNull { it.wireValue == value }
    }
}

/**
 * Public identity metadata. The private seed is never kept here; [toString]
 * only contains public values and the SHA-256 fingerprint.
 */
class DeviceIdentityMetadata internal constructor(
    val server: String,
    val userId: String,
    val deviceId: String,
    publicKeyBytes: ByteArray,
    val fingerprint: String,
    val state: DeviceIdentityState,
    val enrolledAt: String?,
) {
    private val keyBytes: ByteArray = publicKeyBytes.copyOf()

    val publicKey: ByteArray get() = keyBytes.copyOf()

    internal fun rawPublicKey(): ByteArray = keyBytes

    override fun equals(other: Any?): Boolean =
        other is DeviceIdentityMetadata &&
            server == other.server &&
            userId == other.userId &&
            deviceId == other.deviceId &&
            keyBytes.contentEquals(other.keyBytes) &&
            fingerprint == other.fingerprint &&
            state == other.state &&
            enrolledAt == other.enrolledAt

    override fun hashCode(): Int {
        var result = server.hashCode()
        result = 31 * result + userId.hashCode()
        result = 31 * result + deviceId.hashCode()
        result = 31 * result + keyBytes.contentHashCode()
        result = 31 * result + fingerprint.hashCode()
        result = 31 * result + state.hashCode()
        result = 31 * result + (enrolledAt?.hashCode() ?: 0)
        return result
    }

    override fun toString(): String =
        "DeviceIdentityMetadata(server=$server, userId=$userId, deviceId=$deviceId, " +
            "fingerprint=$fingerprint, state=$state, enrolledAt=$enrolledAt)"
}

sealed interface BeginForgetResult {
    data object None : BeginForgetResult
    data class Pending(val identity: DeviceIdentityMetadata) : BeginForgetResult
}

open class DeviceIdentityException(
    message: String,
    cause: Throwable? = null,
    val code: String = "",
) : Exception(message, cause)

/** The file, metadata or authenticated key material can never be valid again. */
class DeviceIdentityCorruptException(message: String, cause: Throwable? = null) : DeviceIdentityException(message, cause)

/** A passing key/disk failure; the stored identity is kept for a later retry. */
class DeviceIdentityStorageException(message: String, cause: Throwable? = null) : DeviceIdentityException(message, cause)

class DeviceIdentityMissingException(message: String = "device identity not found") : DeviceIdentityException(message)

class DeviceIdentityRevocationPendingException(
    message: String = "device identity revocation pending",
    cause: Throwable? = null,
) : DeviceIdentityRemoteException(DeviceIdentityRemoteException.REVOCATION_PENDING, message, cause = cause)

class DeviceIdentityMismatchException(
    message: String = "device identity does not match",
) : DeviceIdentityException(message)

/**
 * One encrypted identity per canonical server/account under [rootDir].
 * Public metadata is strict, bounded JSON; only the 32-byte seed is encrypted.
 * The AAD binds format version, server, user, device, public key, state and
 * enrolledAt. Tampers and unreadable keys fail closed and preserve the file;
 * transient key/IO failures and a non-blocking lock held elsewhere raise
 * [DeviceIdentityStorageException].
 *
 * The cipher keeps its key under a distinct alias per server/account so that
 * [completeForget] destroys only this identity's key. [beginForget] replaces
 * the seed with an authenticated empty plaintext tombstone before network
 * revocation; [completeForget] removes the file and key only after success.
 */
class EncryptedFileDeviceIdentityStore(
    private val rootDir: File,
    server: String,
    userId: String,
    private val cipher: SessionCipher,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val random: SecureRandom = SecureRandom(),
    private val newDeviceId: () -> String = { UUID.randomUUID().toString() },
) {
    private val canonicalServer: String = DeviceIdentityCrypto.requireCanonicalServer(server)
    private val canonicalUserId: String = DeviceIdentityCrypto.requireCanonicalUuid(userId, "user ID")
    // Manager operations serialize on fixed stripes keyed by server/account,
    // not by one store instance, so separate managers share the same lock.
    internal val operationLockKey: String = "$canonicalServer\u0000$canonicalUserId"
    internal val identityFile: File = File(rootDir, identityFileName(canonicalServer, canonicalUserId))
    internal val lockFile: File = File(rootDir, ".${identityFile.name}.lock")
    private val temporaryFile: File = File(rootDir, identityFile.name + ".tmp")
    private val processLock: Mutex
        get() = PROCESS_LOCKS[
            Math.floorMod(identityFile.absoluteFile.normalize().path.hashCode(), PROCESS_LOCKS.size),
        ]

    /** Returns the valid identity or tombstone, or null when no file exists. */
    suspend fun load(): DeviceIdentityMetadata? = locked {
        val record = readVerifiedLocked() ?: return@locked null
        try {
            record.metadata
        } finally {
            record.seed.fill(0)
        }
    }

    /**
     * Creates a random UUID and seed and persists them before returning. An
     * existing local/registered identity is returned unchanged; an existing
     * tombstone or corrupt/unreadable file fails closed and is never replaced.
     */
    suspend fun create(): DeviceIdentityMetadata = locked {
        val existing = readVerifiedLocked()
        if (existing != null) {
            try {
                if (existing.metadata.state == DeviceIdentityState.REVOCATION_PENDING) {
                    throw DeviceIdentityRevocationPendingException()
                }
                return@locked existing.metadata
            } finally {
                existing.seed.fill(0)
            }
        }
        val seed = DeviceIdentityCrypto.generateSeed(random)
        try {
            val deviceId = newDeviceId()
            require(DeviceIdentityCrypto.isCanonicalUuid(deviceId)) { "invalid generated device ID" }
            val publicKey = DeviceIdentityCrypto.derivePublicKey(seed)
            val metadata = DeviceIdentityMetadata(
                server = canonicalServer,
                userId = canonicalUserId,
                deviceId = deviceId,
                publicKeyBytes = publicKey,
                fingerprint = DeviceIdentityCrypto.fingerprint(publicKey),
                state = DeviceIdentityState.LOCAL,
                enrolledAt = null,
            )
            val encryptedSeed = encryptLocked(seed, metadata)
            writeAtomicallyLocked(encodeRecordLocked(metadata, encryptedSeed))
            metadata
        } finally {
            seed.fill(0)
        }
    }

    internal suspend fun signTrust(identity: DeviceIdentityMetadata, payload: ByteArray): ByteArray {
        require(payload.size in 36..DEVICE_TRUST_MAX_WIRE_BYTES)
        val message = payload.copyOf()
        val domain = message.decodeToString(0, 20)
        require(domain == "vault-device-link-v1" || domain == "vault-device-list-v1")
        require(message.copyOfRange(20, 36).toHexString() == canonicalUserId.replace("-", ""))
        return locked {
            val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
            try {
                if (record.metadata != identity || identity.state != DeviceIdentityState.REGISTERED) {
                    throw DeviceIdentityMismatchException()
                }
                DeviceIdentityCrypto.signTrustPayload(message, record.seed)
            } finally {
                record.seed.fill(0)
            }
        }
    }

    /**
     * Narrow private signing domain for a typed recipient ACK. This does not
     * accept arbitrary payloads or relax the trust-signing API. The sole
     * caller, TrustedPairJoinManager, must first authenticate the committed
     * delivery-bound native journal and recheck exact trust/session; this
     * storage primitive independently binds the current registered identity.
     */
    internal suspend fun signDeliveryAck(
        identity: DeviceIdentityMetadata,
        transcript: PairDeliveryAckTranscript,
        checkSession: () -> Unit,
    ): PairDeliveryAckSignatures {
        if (identity.server != canonicalServer || transcript.recipientUserId != canonicalUserId ||
            identity.userId != transcript.recipientUserId || identity.deviceId != transcript.fields.recipientDeviceId ||
            identity.state != DeviceIdentityState.REGISTERED
        ) throw DeviceIdentityMismatchException()
        val stable = transcript.stableStatement()
        val outer = transcript.outerStatement()
        checkSession()
        return locked {
            val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
            var stableSignature: ByteArray? = null
            var outerSignature: ByteArray? = null
            var completed = false
            try {
                if (record.metadata != identity) throw DeviceIdentityMismatchException()
                checkSession()
                val inner = DeviceIdentityCrypto.signMessage(stable, record.seed)
                stableSignature = inner
                val proof = DeviceIdentityCrypto.signMessage(outer, record.seed)
                outerSignature = proof
                checkSession()
                completed = true
                PairDeliveryAckSignatures(proof, inner)
            } finally {
                record.seed.fill(0)
                if (!completed) {
                    stableSignature?.fill(0)
                    outerSignature?.fill(0)
                }
            }
        }
    }

    /** Owner TAKE signer is strict typed, existing registered identity only. */
    internal suspend fun signDeliveryTake(
        identity: DeviceIdentityMetadata,
        transcript: PairDeliveryTakeTranscript,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): ByteArray {
        if (identity.server != canonicalServer || transcript.provisionedOrigin != canonicalServer ||
            transcript.ownerUserId != canonicalUserId || identity.userId != transcript.ownerUserId ||
            identity.deviceId != transcript.fields.ownerDeviceId || identity.state != DeviceIdentityState.REGISTERED
        ) throw DeviceIdentityMismatchException()
        val statement = transcript.outerStatement()
        checkSession()
        transcript.requireFresh(nowMicros())
        return locked {
            val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
            var signature: ByteArray? = null
            var completed = false
            try {
                if (record.metadata != identity) throw DeviceIdentityMismatchException()
                checkSession()
                transcript.requireFresh(nowMicros())
                val proof = DeviceIdentityCrypto.signMessage(statement, record.seed)
                signature = proof
                checkSession()
                transcript.requireFresh(nowMicros())
                completed = true
                proof
            } finally {
                record.seed.fill(0)
                if (!completed) signature?.fill(0)
            }
        }
    }

    /** Recipient READ signer is strict typed, existing registered identity only. */
    internal suspend fun signDeliveryRead(
        identity: DeviceIdentityMetadata,
        transcript: PairDeliveryReadTranscript,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): ByteArray {
        if (identity.server != canonicalServer || transcript.provisionedOrigin != canonicalServer ||
            transcript.scope.recipientUserId != canonicalUserId || identity.userId != transcript.scope.recipientUserId ||
            identity.deviceId != transcript.scope.recipientDeviceId || identity.state != DeviceIdentityState.REGISTERED
        ) throw DeviceIdentityMismatchException()
        val statement = transcript.outerStatement()
        checkSession()
        transcript.requireFresh(nowMicros())
        return locked {
            val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
            var signature: ByteArray? = null
            var completed = false
            try {
                if (record.metadata != identity) throw DeviceIdentityMismatchException()
                checkSession()
                transcript.requireFresh(nowMicros())
                val proof = DeviceIdentityCrypto.signMessage(statement, record.seed)
                signature = proof
                checkSession()
                transcript.requireFresh(nowMicros())
                completed = true
                proof
            } finally {
                record.seed.fill(0)
                if (!completed) signature?.fill(0)
            }
        }
    }

    /** Owner manifest-status signer is strict typed, existing registered identity only. */
    internal suspend fun signDeliveryManifestStatus(
        identity: DeviceIdentityMetadata,
        transcript: PairDeliveryManifestStatusTranscript,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): ByteArray {
        if (identity.server != canonicalServer || transcript.provisionedOrigin != canonicalServer ||
            transcript.scope.ownerUserId != canonicalUserId || identity.userId != transcript.scope.ownerUserId ||
            identity.deviceId != transcript.scope.ownerDeviceId || identity.state != DeviceIdentityState.REGISTERED
        ) throw DeviceIdentityMismatchException()
        val statement = transcript.outerStatement()
        checkSession()
        transcript.requireFresh(nowMicros())
        return locked {
            val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
            var signature: ByteArray? = null
            var completed = false
            try {
                if (record.metadata != identity) throw DeviceIdentityMismatchException()
                checkSession()
                transcript.requireFresh(nowMicros())
                val proof = DeviceIdentityCrypto.signMessage(statement, record.seed)
                signature = proof
                checkSession()
                transcript.requireFresh(nowMicros())
                completed = true
                proof
            } finally {
                record.seed.fill(0)
                if (!completed) signature?.fill(0)
            }
        }
    }

    /** Narrow owner manifest + fresh outer proof from the current registered identity. */
    internal suspend fun signDeliveryPublish(
        identity: DeviceIdentityMetadata,
        transcript: PairDeliveryPublishTranscript,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): PairDeliveryPublishSignatures {
        if (identity.server != canonicalServer || transcript.provisionedOrigin != canonicalServer ||
            transcript.scope.ownerUserId != canonicalUserId || identity.userId != transcript.scope.ownerUserId ||
            identity.deviceId != transcript.scope.ownerDeviceId || identity.state != DeviceIdentityState.REGISTERED
        ) throw DeviceIdentityMismatchException()
        val stable = transcript.stableStatement()
        val outer = transcript.outerStatement()
        checkSession()
        transcript.requireFresh(nowMicros())
        return locked {
            val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
            var stableSignature: ByteArray? = null
            var outerSignature: ByteArray? = null
            var completed = false
            try {
                if (record.metadata != identity) throw DeviceIdentityMismatchException()
                checkSession()
                transcript.requireFresh(nowMicros())
                val manifest = DeviceIdentityCrypto.signMessage(stable, record.seed)
                stableSignature = manifest
                checkSession()
                transcript.requireFresh(nowMicros())
                val proof = DeviceIdentityCrypto.signMessage(outer, record.seed)
                outerSignature = proof
                checkSession()
                transcript.requireFresh(nowMicros())
                completed = true
                PairDeliveryPublishSignatures(proof, manifest)
            } finally {
                record.seed.fill(0)
                if (!completed) {
                    stableSignature?.fill(0)
                    outerSignature?.fill(0)
                }
            }
        }
    }

    internal suspend fun issueMlsKeyPackage(
        identity: DeviceIdentityMetadata,
        stateJson: String,
        scope: ByteArray,
        wrappingKey: ByteArray,
        checkSession: () -> Unit = {},
    ): IssuedKeyPackageRecord = locked {
        checkSession()
        require(scope.size == 32 && scope.any { it != 0.toByte() }) {
            "invalid MLS issuance scope"
        }
        require(wrappingKey.size == KEY_PACKAGE_WRAPPING_KEY_BYTES) { "invalid wrapping key" }
        val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
        try {
            if (identity.state != DeviceIdentityState.REGISTERED ||
                record.metadata != identity ||
                record.metadata.state != DeviceIdentityState.REGISTERED
            ) {
                throw DeviceIdentityMismatchException()
            }
            checkSession()
            val issued = issueSealedKeyPackage(
                stateJson,
                identity.userId,
                identity.deviceId,
                scope,
                wrappingKey,
                object : KeyPackageSigner {
                    override fun sign(content: ByteArray): ByteArray? {
                        checkSession()
                        if (!isValidMlsSignContent(content)) return null
                        val signature = DeviceIdentityCrypto.signTrustPayload(content, record.seed)
                        checkSession()
                        return signature
                    }
                },
            )
            checkSession()
            issued
        } finally {
            record.seed.fill(0)
        }
    }

    internal suspend fun createMlsPair(
        identity: DeviceIdentityMetadata,
        selfStateJson: String,
        peerStateJson: String,
        peerUserId: String,
        peerDeviceId: String,
        groupId: String,
        peerKeyPackage: ByteArray,
        checkSession: () -> Unit = {},
    ): PairSessionCreateResult = createMlsPairInternal(
        identity = identity,
        selfStateJson = selfStateJson,
        peerStateJson = peerStateJson,
        peerUserId = peerUserId,
        peerDeviceId = peerDeviceId,
        groupId = groupId,
        roomId = null,
        peerKeyPackage = peerKeyPackage,
        checkSession = checkSession,
    )

    internal suspend fun createRoomBoundMlsPair(
        identity: DeviceIdentityMetadata,
        selfStateJson: String,
        peerStateJson: String,
        peerUserId: String,
        peerDeviceId: String,
        groupId: String,
        roomId: String,
        peerKeyPackage: ByteArray,
        checkSession: () -> Unit = {},
    ): PairSessionCreateResult = createMlsPairInternal(
        identity = identity,
        selfStateJson = selfStateJson,
        peerStateJson = peerStateJson,
        peerUserId = peerUserId,
        peerDeviceId = peerDeviceId,
        groupId = groupId,
        roomId = roomId,
        peerKeyPackage = peerKeyPackage,
        checkSession = checkSession,
    )

    /**
     * Prerequisite only: exercise a fresh native owner candidate and authentic
     * sealed reopen, then discard sealed state and every artifact. No handle,
     * artifact, local journal write, PUBLISH or admission is provided.
     *
     * Caller holds the exact pair owner lock and temporary state key, and
     * independently verifies the current TAKE transport, accepted trust
     * snapshots and current session before/after this synchronous callback.
     * No trust/SQLite/identity cross-file atomicity is claimed here.
     */
    @Suppress("LongParameterList")
    internal fun verifyFreshOwnerJournalCandidate(
        identity: DeviceIdentityMetadata,
        ownAccepted: DeviceTrustAccepted,
        peerAccepted: DeviceTrustAccepted,
        transcript: PairDeliveryTakeTranscript,
        expectedDeployment: String,
        expectedFamily: String,
        selected: PairJournalOwnerDelivery,
        peerWire: ByteArray,
        boundAtMicros: Long,
        expiresAtMicros: Long,
        pairStore: PairStateWrappingKeyStore,
        stateKey: ByteArray,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): String = freshOwnerJournalCandidate(
        identity, ownAccepted, peerAccepted, transcript, expectedDeployment, expectedFamily, selected, peerWire,
        boundAtMicros, expiresAtMicros, pairStore, stateKey, checkSession, nowMicros, null,
    ).sealedDigest

    /**
     * Concrete fresh owner install only. Caller holds pair owner lock and
     * temporary state key after a verified live TAKE, independently checks
     * current trust/session before and after, and must perform a separate
     * existing-only reopen. No artifacts or live MLS handle escape.
     */
    @Suppress("LongParameterList")
    internal fun installFreshOwnerJournalCandidate(
        identity: DeviceIdentityMetadata,
        ownAccepted: DeviceTrustAccepted,
        peerAccepted: DeviceTrustAccepted,
        transcript: PairDeliveryTakeTranscript,
        expectedDeployment: String,
        expectedFamily: String,
        context: OwnerPendingContext,
        peerWire: ByteArray,
        pairStore: PairStateWrappingKeyStore,
        stateKey: ByteArray,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
    ): OwnerPublishPending {
        if (context.server != canonicalServer || context.deployment != expectedDeployment ||
            context.family != expectedFamily
        ) throw DeviceIdentityMismatchException()
        return freshOwnerJournalCandidate(
            identity, ownAccepted, peerAccepted, transcript, expectedDeployment, expectedFamily,
            context.nativeDelivery(), peerWire, context.boundAtMicros, context.expiresAtMicros,
            pairStore, stateKey, checkSession, nowMicros, context,
        )
    }

    /** The only variant that persists is the concrete owner journal above.
     * The verify-only route continues to discard everything but a digest. */
    @Suppress("LongParameterList")
    private fun freshOwnerJournalCandidate(
        identity: DeviceIdentityMetadata,
        ownAccepted: DeviceTrustAccepted,
        peerAccepted: DeviceTrustAccepted,
        transcript: PairDeliveryTakeTranscript,
        expectedDeployment: String,
        expectedFamily: String,
        selected: PairJournalOwnerDelivery,
        peerWire: ByteArray,
        boundAtMicros: Long,
        expiresAtMicros: Long,
        pairStore: PairStateWrappingKeyStore,
        stateKey: ByteArray,
        checkSession: () -> Unit,
        nowMicros: () -> Long,
        persistedContext: OwnerPendingContext?,
    ): OwnerPublishPending {
        // Copy the generated mutable UniFFI record and bytes before validation.
        val delivery = selected.copy()
        val f = transcript.fields
        if (identity.server != canonicalServer || identity.userId != canonicalUserId ||
            identity.state != DeviceIdentityState.REGISTERED ||
            transcript.provisionedOrigin != canonicalServer || transcript.ownerUserId != canonicalUserId ||
            identity.deviceId != f.ownerDeviceId || delivery.ownerUserId != identity.userId ||
            delivery.ownerDeviceId != identity.deviceId || delivery.recipientUserId != transcript.recipientUserId ||
            delivery.recipientDeviceId != f.recipientDeviceId || delivery.roomId != f.roomId || delivery.groupId != f.groupId ||
            f.ownerTrust <= 0L || f.recipientTrust <= 0L ||
            delivery.ownerTrustVersion != f.ownerTrust.toULong() || delivery.recipientTrustVersion != f.recipientTrust.toULong() ||
            ownAccepted.version != delivery.ownerTrustVersion || peerAccepted.version != delivery.recipientTrustVersion ||
            !DeviceIdentityCrypto.isCanonicalUuid(expectedDeployment) || !DeviceIdentityCrypto.isCanonicalUuid(expectedFamily) ||
            transcript.challenge.deploymentId != expectedDeployment || transcript.challenge.familyId != expectedFamily ||
            !PairDeliveryManifest.activeDeviceKey(ownAccepted, identity.userId, identity.deviceId).contentEquals(identity.publicKey)
        ) throw DeviceIdentityMismatchException()
        PairDeliveryManifest.activeDeviceKey(peerAccepted, delivery.recipientUserId, delivery.recipientDeviceId)
        pairStore.requireScope(canonicalServer, identity.userId, identity.deviceId,
            delivery.recipientUserId, delivery.recipientDeviceId, delivery.roomId, delivery.groupId)
        PairDeliveryManifest.digest(delivery.binding)
        PairDeliveryManifest.digest(delivery.reference)
        PairDeliveryManifest.digest(delivery.wireDigest)
        if (peerWire.size !in 1..16 * 1024 || stateKey.size != 32 || stateKey.all { it == 0.toByte() }) {
            throw TrustedPairInitiationException()
        }
        // Independent expected deployment/family and protected pair scope,
        // never read from a server response or a journal projection alone.
        val nativeBaseScope = persistedContext?.nativeBaseScope(pairStore) ?: DeviceIdentityCrypto.sha256Hex(
            "vault-chat/e2ee/pair-owner-protected-scope/v1".encodeToByteArray() + byteArrayOf(0) +
                pairStore.journalScopeDigest.hexToByteArray() + expectedDeployment.replace("-", "").hexToByteArray() +
                expectedFamily.replace("-", "").hexToByteArray(),
        ).hexToByteArray()
        val wire = peerWire.copyOf()
        fun gate() {
            checkSession()
            pairStore.requireActiveSession()
            val now = nowMicros()
            transcript.requireFresh(now)
            if (boundAtMicros <= 0L || boundAtMicros > now ||
                expiresAtMicros <= now || expiresAtMicros <= boundAtMicros ||
                expiresAtMicros - boundAtMicros > 86_400_000_000L
            ) throw TrustedPairInitiationException()
        }
        try {
            gate()
            if (DeviceIdentityCrypto.sha256Hex(wire) != delivery.wireDigest) throw TrustedPairInitiationException()
            // Already under pair owner lock; never suspend or wait on identity
            // mutex here, and never invoke pair operations from identity lock.
            if (!processLock.tryLock()) throw DeviceIdentityStorageException("device identity is already locked")
            try {
                return withFileLock {
                    gate()
                    val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
                    try {
                        if (record.metadata != identity || record.metadata.state != DeviceIdentityState.REGISTERED) {
                            throw DeviceIdentityMismatchException()
                        }
                        // Burn the exact local owner reservation *before*
                        // creating the native session; ambiguity never retries.
                        val reservation = persistedContext?.let {
                            PairStateOwnerJournal.reserveFresh(pairStore, it, { gate() }, nowMicros)
                        }
                        val signer = object : PairSessionSigner {
                            override fun sign(content: ByteArray): ByteArray? {
                                gate()
                                if (!isValidMlsPairCreateSignContent(content)) return null
                                val signature = DeviceIdentityCrypto.signTrustPayload(content, record.seed)
                                try { gate(); return signature } catch (e: Throwable) { signature.fill(0); throw e }
                            }
                        }
                        val candidate = try {
                            prepareRoomBoundPairJournalOwner(ownAccepted.stateJson, peerAccepted.stateJson,
                                delivery, wire, stateKey, nativeBaseScope, signer)
                        } catch (_: PairSessionException) { throw TrustedPairInitiationException() }
                        try {
                            gate()
                            if (candidate.epoch != PairDeliveryManifest.INITIAL_EPOCH || candidate.generation != 1uL ||
                                candidate.sealed.size !in 1..(1024 * 1024)
                            ) throw TrustedPairInitiationException()
                            val manifestScope = PairDeliveryManifestScope(delivery.binding, delivery.roomId, delivery.groupId,
                                delivery.ownerUserId, delivery.ownerDeviceId, delivery.recipientUserId, delivery.recipientDeviceId,
                                f.ownerTrust, f.recipientTrust, delivery.reference, delivery.wireDigest)
                            val expectedManifest = DeviceIdentityCrypto.sha256Hex(PairDeliveryManifest.statement(
                                manifestScope, candidate.commit, candidate.welcome, candidate.ratchetTree))
                            if (expectedManifest != candidate.manifestDigest) throw TrustedPairInitiationException()
                            val digest = DeviceIdentityCrypto.sha256Hex(candidate.sealed)
                            val result = if (persistedContext != null) {
                                // Exact native readback and byte equality within
                                // the v5 transaction before committing. An
                                // exception after commit is not rollback.
                                PairStateOwnerJournal.installReserved(
                                    requireNotNull(reservation), pairStore, persistedContext, ownAccepted, peerAccepted,
                                    stateKey, candidate, { gate() }, nowMicros,
                                )
                            } else {
                                val authenticated = try {
                                    authenticateRoomBoundPairJournalOwner(ownAccepted.stateJson, peerAccepted.stateJson,
                                        delivery, expectedManifest, candidate.sealed, stateKey, nativeBaseScope)
                                } catch (_: PairSessionException) { throw TrustedPairInitiationException() }
                                if (authenticated != digest) throw TrustedPairInitiationException()
                                OwnerPublishPending(expectedManifest, authenticated)
                            }
                            if (result != OwnerPublishPending(expectedManifest, digest)) throw TrustedPairInitiationException()
                            gate()
                            result // Local witness only; never an ACK or permission to send.
                        } finally {
                            candidate.sealed.fill(0)
                            candidate.commit.fill(0)
                            candidate.welcome.fill(0)
                            candidate.ratchetTree.fill(0)
                        }
                    } finally { record.seed.fill(0) }
                }
            } finally { processLock.unlock() }
        } finally {
            wire.fill(0)
            nativeBaseScope.fill(0)
        }
    }

    private suspend fun createMlsPairInternal(
        identity: DeviceIdentityMetadata,
        selfStateJson: String,
        peerStateJson: String,
        peerUserId: String,
        peerDeviceId: String,
        groupId: String,
        roomId: String?,
        peerKeyPackage: ByteArray,
        checkSession: () -> Unit,
    ): PairSessionCreateResult {
        require(peerKeyPackage.size in 1..16 * 1024)
        val wireCopy = peerKeyPackage.copyOf()
        var pending: PairSessionCreateResult? = null
        try {
            val result = locked {
                checkSession()
                val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
                try {
                    if (identity.state != DeviceIdentityState.REGISTERED ||
                        record.metadata != identity ||
                        record.metadata.state != DeviceIdentityState.REGISTERED
                    ) {
                        throw DeviceIdentityMismatchException()
                    }
                    checkSession()
                    val signer = object : PairSessionSigner {
                        override fun sign(content: ByteArray): ByteArray? {
                            checkSession()
                            if (!isValidMlsPairCreateSignContent(content)) return null
                            val signature = DeviceIdentityCrypto.signTrustPayload(content, record.seed)
                            checkSession()
                            return signature
                        }
                    }
                    val created = if (roomId == null) {
                        createPairSession(
                            selfStateJson,
                            identity.userId,
                            identity.deviceId,
                            peerStateJson,
                            peerUserId,
                            peerDeviceId,
                            groupId,
                            wireCopy,
                            signer,
                        )
                    } else {
                        createRoomBoundPairSession(
                            selfStateJson,
                            identity.userId,
                            identity.deviceId,
                            peerStateJson,
                            peerUserId,
                            peerDeviceId,
                            groupId,
                            roomId,
                            wireCopy,
                            signer,
                        )
                    }
                    try {
                        checkSession()
                    } catch (e: Throwable) {
                        runCatching { created.session.destroy() }
                        throw e
                    }
                    pending = created
                    created
                } finally {
                    record.seed.fill(0)
                }
            }
            checkSession()
            pending = null
            return result
        } finally {
            pending?.let { runCatching { it.session.destroy() } }
            wireCopy.fill(0)
        }
    }

    internal suspend fun sendMlsPair(
        identity: DeviceIdentityMetadata,
        session: PairSession,
        selfStateJson: String,
        peerStateJson: String,
        aad: ByteArray,
        plaintext: ByteArray,
        checkSession: () -> Unit = {},
    ): ByteArray {
        require(aad.size in 1..1024 && plaintext.size in 1..16 * 1024)
        val aadCopy = aad.copyOf()
        val plaintextCopy = plaintext.copyOf()
        var pending: ByteArray? = null
        try {
            val result = locked {
                checkSession()
                val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
                try {
                    if (identity.state != DeviceIdentityState.REGISTERED ||
                        record.metadata != identity ||
                        record.metadata.state != DeviceIdentityState.REGISTERED
                    ) {
                        throw DeviceIdentityMismatchException()
                    }
                    checkSession()
                    val ciphertext = session.send(
                        selfStateJson,
                        peerStateJson,
                        aadCopy,
                        plaintextCopy,
                        object : PairSessionSigner {
                            override fun sign(content: ByteArray): ByteArray? {
                                checkSession()
                                if (!isValidMlsPairSendSignContent(content)) return null
                                val signature = DeviceIdentityCrypto.signTrustPayload(content, record.seed)
                                checkSession()
                                return signature
                            }
                        },
                    )
                    try {
                        checkSession()
                    } catch (e: Throwable) {
                        ciphertext.fill(0)
                        throw e
                    }
                    pending = ciphertext
                    ciphertext
                } finally {
                    record.seed.fill(0)
                }
            }
            checkSession()
            pending = null
            return result
        } finally {
            pending?.fill(0)
            aadCopy.fill(0)
            plaintextCopy.fill(0)
        }
    }

    internal suspend fun sendMlsPairEnvelope(
        identity: DeviceIdentityMetadata,
        session: PairSession,
        selfStateJson: String,
        peerStateJson: String,
        clientMessageId: String,
        plaintext: ByteArray,
        checkSession: () -> Unit = {},
    ): ByteArray {
        DeviceIdentityCrypto.requireCanonicalUuid(clientMessageId, "client message ID")
        require(plaintext.size in 1..16 * 1024)
        val plaintextCopy = plaintext.copyOf()
        var pending: ByteArray? = null
        try {
            val result = locked {
                checkSession()
                val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
                try {
                    if (identity.state != DeviceIdentityState.REGISTERED ||
                        record.metadata != identity ||
                        record.metadata.state != DeviceIdentityState.REGISTERED
                    ) {
                        throw DeviceIdentityMismatchException()
                    }
                    checkSession()
                    val envelope = session.sendEnvelope(
                        selfStateJson,
                        peerStateJson,
                        clientMessageId,
                        plaintextCopy,
                        object : PairSessionSigner {
                            override fun sign(content: ByteArray): ByteArray? {
                                checkSession()
                                if (!isValidMlsPairEnvelopeSignContent(content)) return null
                                val signature = DeviceIdentityCrypto.signTrustPayload(content, record.seed)
                                checkSession()
                                return signature
                            }
                        },
                    )
                    try {
                        checkSession()
                    } catch (e: Throwable) {
                        envelope.fill(0)
                        throw e
                    }
                    pending = envelope
                    envelope
                } finally {
                    record.seed.fill(0)
                }
            }
            checkSession()
            pending = null
            return result
        } finally {
            pending?.fill(0)
            plaintextCopy.fill(0)
        }
    }

    /** Signs an enrollment statement with the fixed audience using the stored seed. */
    suspend fun signEnrollment(
        userId: String,
        deviceId: String,
        publicKey: ByteArray,
        challenge: ByteArray,
    ): ByteArray {
        DeviceIdentityCrypto.requireCanonicalUuid(userId, "user ID")
        DeviceIdentityCrypto.requireCanonicalUuid(deviceId, "device ID")
        require(publicKey.size == DeviceIdentityCrypto.PUBLIC_KEY_BYTES) { "invalid public key" }
        require(challenge.size == DeviceIdentityCrypto.CHALLENGE_BYTES) { "invalid challenge" }
        if (userId != canonicalUserId) throw DeviceIdentityMismatchException("user ID does not match stored account")
        return locked {
            val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
            try {
                if (record.metadata.state == DeviceIdentityState.REVOCATION_PENDING) {
                    throw DeviceIdentityRevocationPendingException()
                }
                if (record.metadata.deviceId != deviceId || !record.metadata.rawPublicKey().contentEquals(publicKey)) {
                    throw DeviceIdentityMismatchException()
                }
                val statement = DeviceIdentityCrypto.canonicalEnrollmentStatement(
                    userId = canonicalUserId,
                    deviceId = record.metadata.deviceId,
                    challenge = challenge,
                    publicKey = record.metadata.rawPublicKey(),
                )
                DeviceIdentityCrypto.signEnrollmentStatement(statement, record.seed)
            } finally {
                record.seed.fill(0)
            }
        }
    }

    /** Moves a local identity to registered; repeating it does not rewrite the file. */
    suspend fun markRegistered(
        deviceId: String,
        publicKey: ByteArray,
        enrolledAt: String,
    ): DeviceIdentityMetadata {
        DeviceIdentityCrypto.requireCanonicalUuid(deviceId, "device ID")
        require(publicKey.size == DeviceIdentityCrypto.PUBLIC_KEY_BYTES) { "invalid public key" }
        validateEnrolledAt(enrolledAt)
        return locked {
            val record = readVerifiedLocked() ?: throw DeviceIdentityMissingException()
            try {
                if (record.metadata.state == DeviceIdentityState.REVOCATION_PENDING) {
                    throw DeviceIdentityRevocationPendingException()
                }
                if (record.metadata.deviceId != deviceId || !record.metadata.rawPublicKey().contentEquals(publicKey)) {
                    throw DeviceIdentityMismatchException()
                }
                if (record.metadata.state == DeviceIdentityState.REGISTERED) {
                    return@locked record.metadata
                }
                val updated = DeviceIdentityMetadata(
                    server = record.metadata.server,
                    userId = record.metadata.userId,
                    deviceId = record.metadata.deviceId,
                    publicKeyBytes = record.metadata.rawPublicKey(),
                    fingerprint = record.metadata.fingerprint,
                    state = DeviceIdentityState.REGISTERED,
                    enrolledAt = enrolledAt,
                )
                val encryptedSeed = encryptLocked(record.seed, updated)
                writeAtomicallyLocked(encodeRecordLocked(updated, encryptedSeed))
                updated
            } finally {
                record.seed.fill(0)
            }
        }
    }

    /**
     * Replaces the seed plaintext with an authenticated empty-plaintext
     * revocation-pending tombstone before any network revoke. Repeating it is
     * idempotent.
     */
    suspend fun beginForget(): BeginForgetResult = locked {
        val record = readVerifiedLocked() ?: return@locked BeginForgetResult.None
        try {
            if (record.metadata.state == DeviceIdentityState.REVOCATION_PENDING) {
                return@locked BeginForgetResult.Pending(record.metadata)
            }
            val tombstone = DeviceIdentityMetadata(
                server = record.metadata.server,
                userId = record.metadata.userId,
                deviceId = record.metadata.deviceId,
                publicKeyBytes = record.metadata.rawPublicKey(),
                fingerprint = record.metadata.fingerprint,
                state = DeviceIdentityState.REVOCATION_PENDING,
                enrolledAt = record.metadata.enrolledAt,
            )
            val encryptedSeed = encryptLocked(ByteArray(0), tombstone)
            writeAtomicallyLocked(encodeRecordLocked(tombstone, encryptedSeed))
            BeginForgetResult.Pending(tombstone)
        } finally {
            record.seed.fill(0)
        }
    }

    /**
     * Removes the tombstone file and this account's cipher key after the server
     * revoke succeeded. Refuses active identities and mismatched devices.
     */
    suspend fun completeForget(deviceId: String) {
        DeviceIdentityCrypto.requireCanonicalUuid(deviceId, "device ID")
        locked { completeForgetLocked(deviceId) }
    }

    /**
     * Destroys this account's key after an interrupted [completeForget] already
     * removed the identity file. Refuses when any identity file exists, so an
     * active or tombstoned identity is never stripped of its key.
     */
    internal suspend fun completeForgetWithoutFile() {
        locked { destroyKeyWithoutIdentityFileLocked() }
    }

    private fun completeForgetLocked(deviceId: String) {
        val record = readVerifiedLocked()
        if (record == null) {
            destroyKeyWithoutIdentityFileLocked()
            return
        }
        try {
            if (record.metadata.state != DeviceIdentityState.REVOCATION_PENDING) {
                throw DeviceIdentityMismatchException("device identity is not pending revocation")
            }
            if (record.metadata.deviceId != deviceId) throw DeviceIdentityMismatchException()
            deleteIdentityFileLocked()
            destroyKeyLocked()
        } finally {
            record.seed.fill(0)
        }
    }

    private fun destroyKeyWithoutIdentityFileLocked() {
        if (identityFile.exists()) {
            throw DeviceIdentityMismatchException("device identity file still exists")
        }
        destroyKeyLocked()
    }

    private suspend fun <T> locked(block: () -> T): T = withContext(io) {
        processLock.withLock {
            withFileLock(block)
        }
    }

    private fun <T> withFileLock(block: () -> T): T {
        ensureRootDirectory()
        val file = try {
            RandomAccessFile(lockFile, "rw")
        } catch (e: IOException) {
            throw DeviceIdentityStorageException("cannot open device identity lock", e)
        }
        file.use {
            val lock = try {
                it.channel.tryLock()
            } catch (e: IOException) {
                throw DeviceIdentityStorageException("cannot lock device identity", e)
            } catch (e: OverlappingFileLockException) {
                throw DeviceIdentityStorageException("device identity is already locked", e)
            }
            if (lock == null) {
                throw DeviceIdentityStorageException("device identity is already locked")
            }
            try {
                return block()
            } finally {
                runCatching { lock.release() }
            }
        }
    }

    private fun ensureRootDirectory() {
        if (!rootDir.isDirectory && !rootDir.mkdirs() && !rootDir.isDirectory) {
            throw DeviceIdentityStorageException("cannot create device identity directory")
        }
    }

    private fun readVerifiedLocked(): VerifiedRecord? {
        if (!identityFile.exists()) return null
        val bytes = readBoundedLocked()
        val parsed = parseRecordLocked(bytes)
        val seed = decryptSeedLocked(parsed)
        return VerifiedRecord(parsed.metadata, seed)
    }

    private fun readBoundedLocked(): ByteArray {
        if (identityFile.length() > MAX_FILE_BYTES) {
            throw corrupt("device identity file is too large")
        }
        return try {
            FileInputStream(identityFile).use { input ->
                val buffer = ByteArray(MAX_FILE_BYTES + 1)
                var total = 0
                while (total < buffer.size) {
                    val read = input.read(buffer, total, buffer.size - total)
                    if (read < 0) break
                    total += read
                }
                if (total > MAX_FILE_BYTES) throw corrupt("device identity file is too large")
                buffer.copyOf(total)
            }
        } catch (e: DeviceIdentityCorruptException) {
            throw e
        } catch (e: IOException) {
            throw DeviceIdentityStorageException("cannot read device identity file", e)
        }
    }

    private fun parseRecordLocked(bytes: ByteArray): ParsedRecord {
        if (bytes.isEmpty()) throw corrupt("device identity file is empty")
        if (bytes.size > MAX_FILE_BYTES) throw corrupt("device identity file is too large")
        if (bytes.size >= 3 && bytes[0] == 0xef.toByte() && bytes[1] == 0xbb.toByte() && bytes[2] == 0xbf.toByte()) {
            throw corrupt("device identity file has a byte order mark")
        }
        val text = try {
            bytes.decodeToString(throwOnInvalidSequence = true)
        } catch (e: Exception) {
            throw corrupt("device identity file is not UTF-8", e)
        }
        val element = try {
            json.parseToJsonElement(text)
        } catch (e: Exception) {
            throw corrupt("device identity JSON is invalid", e)
        }
        val obj = element as? JsonObject ?: throw corrupt("device identity JSON is not an object")
        if (obj.keys != REQUIRED_KEYS) throw corrupt("device identity fields are invalid")

        val versionElement = obj["version"]
        if (versionElement !is JsonPrimitive) throw corrupt("unsupported device identity version")
        if (versionElement.isString || versionElement.intOrNull != FORMAT_VERSION) {
            throw corrupt("unsupported device identity version")
        }
        val server = obj.requireStringField("server")
        if (server != canonicalServer) throw corrupt("device identity server mismatch")
        val userId = obj.requireStringField("user_id")
        if (userId != canonicalUserId) throw corrupt("device identity user mismatch")
        val deviceId = obj.requireStringField("device_id")
        if (!DeviceIdentityCrypto.isCanonicalUuid(deviceId)) throw corrupt("invalid device identifier")
        val publicKey = decodeBase64Strict(obj.requireStringField("public_key"), "public_key")
        if (publicKey.size != DeviceIdentityCrypto.PUBLIC_KEY_BYTES) throw corrupt("invalid device public key")
        val fingerprint = obj.requireStringField("fingerprint")
        if (!isLowerHex64(fingerprint) || fingerprint != DeviceIdentityCrypto.fingerprint(publicKey)) {
            throw corrupt("invalid device fingerprint")
        }
        val state = DeviceIdentityState.fromWire(obj.requireStringField("state"))
            ?: throw corrupt("unsupported device identity state")
        val enrolledElement = obj["enrolled_at"]
        val enrolledAt: String? = if (enrolledElement is JsonNull) {
            null
        } else {
            if (enrolledElement !is JsonPrimitive || !enrolledElement.isString) {
                throw corrupt("invalid enrollment timestamp")
            }
            val value = enrolledElement.content
            try {
                validateEnrolledAt(value)
            } catch (e: IllegalArgumentException) {
                throw corrupt("invalid enrollment timestamp", e)
            }
        }
        when (state) {
            DeviceIdentityState.LOCAL -> if (enrolledAt != null) throw corrupt("unexpected enrollment timestamp")
            DeviceIdentityState.REGISTERED -> if (enrolledAt == null) throw corrupt("missing enrollment timestamp")
            DeviceIdentityState.REVOCATION_PENDING -> Unit
        }
        val encryptedSeed = decodeBase64Strict(obj.requireStringField("encrypted_seed"), "encrypted_seed")
        if (encryptedSeed.isEmpty()) throw corrupt("invalid encrypted seed")
        val metadata = DeviceIdentityMetadata(
            server = server,
            userId = userId,
            deviceId = deviceId,
            publicKeyBytes = publicKey,
            fingerprint = fingerprint,
            state = state,
            enrolledAt = enrolledAt,
        )
        return ParsedRecord(metadata, encryptedSeed)
    }

    private fun decryptSeedLocked(parsed: ParsedRecord): ByteArray {
        val plaintext = try {
            cipher.decrypt(parsed.encryptedSeed, associatedData(parsed.metadata))
        } catch (e: AEADBadTagException) {
            throw corrupt("device identity ciphertext is invalid", e)
        } catch (e: UnreadableSessionException) {
            throw corrupt("device identity key is unreadable", e)
        } catch (e: Exception) {
            throw DeviceIdentityStorageException("device identity decryption failed", e)
        }
        try {
            if (parsed.metadata.state == DeviceIdentityState.REVOCATION_PENDING) {
                if (plaintext.isNotEmpty()) throw corrupt("tombstone carries key material")
            } else {
                if (plaintext.size != DeviceIdentityCrypto.SEED_BYTES) {
                    throw corrupt("invalid stored device seed")
                }
                val derived = try {
                    DeviceIdentityCrypto.derivePublicKey(plaintext)
                } catch (e: IllegalArgumentException) {
                    throw corrupt("invalid stored device seed", e)
                }
                if (!derived.contentEquals(parsed.metadata.rawPublicKey())) {
                    throw corrupt("stored device key does not match public key")
                }
            }
            return plaintext
        } catch (e: Exception) {
            plaintext.fill(0)
            throw e
        }
    }

    private fun encryptLocked(plaintext: ByteArray, metadata: DeviceIdentityMetadata): ByteArray =
        try {
            cipher.encrypt(plaintext, associatedData(metadata))
        } catch (e: Exception) {
            throw DeviceIdentityStorageException("device identity encryption failed", e)
        }

    private fun destroyKeyLocked() {
        try {
            cipher.destroyKey()
        } catch (e: Exception) {
            throw DeviceIdentityStorageException("cannot destroy device identity key", e)
        }
    }

    private fun encodeRecordLocked(metadata: DeviceIdentityMetadata, encryptedSeed: ByteArray): ByteArray {
        val enrolledElement: JsonElement = metadata.enrolledAt?.let { JsonPrimitive(it) } ?: JsonNull
        val root = buildJsonObject {
            put("version", JsonPrimitive(FORMAT_VERSION))
            put("server", JsonPrimitive(metadata.server))
            put("user_id", JsonPrimitive(metadata.userId))
            put("device_id", JsonPrimitive(metadata.deviceId))
            put("public_key", JsonPrimitive(Base64.getEncoder().encodeToString(metadata.rawPublicKey())))
            put("fingerprint", JsonPrimitive(metadata.fingerprint))
            put("state", JsonPrimitive(metadata.state.wireValue))
            put("enrolled_at", enrolledElement)
            put("encrypted_seed", JsonPrimitive(Base64.getEncoder().encodeToString(encryptedSeed)))
        }
        val bytes = json.encodeToString(JsonElement.serializer(), root).encodeToByteArray()
        if (bytes.size > MAX_FILE_BYTES) throw DeviceIdentityStorageException("device identity record is too large")
        return bytes
    }

    private fun writeAtomicallyLocked(bytes: ByteArray) {
        if (bytes.size > MAX_FILE_BYTES) throw DeviceIdentityStorageException("device identity record is too large")
        try {
            FileOutputStream(temporaryFile).use { output ->
                output.write(bytes)
                output.flush()
                output.fd.sync()
            }
            Files.move(
                temporaryFile.toPath(),
                identityFile.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (e: IOException) {
            runCatching { temporaryFile.delete() }
            throw DeviceIdentityStorageException("cannot persist device identity", e)
        }
    }

    private fun deleteIdentityFileLocked() {
        try {
            if (identityFile.exists() && !identityFile.delete()) {
                throw IOException("could not delete device identity file")
            }
        } catch (e: IOException) {
            throw DeviceIdentityStorageException("cannot delete device identity", e)
        }
    }

    private class VerifiedRecord(val metadata: DeviceIdentityMetadata, val seed: ByteArray)

    private class ParsedRecord(val metadata: DeviceIdentityMetadata, val encryptedSeed: ByteArray)

    companion object {
        const val MAX_FILE_BYTES = 4096
        const val FORMAT_VERSION = 1
        private val REQUIRED_KEYS = setOf(
            "version",
            "server",
            "user_id",
            "device_id",
            "public_key",
            "fingerprint",
            "state",
            "enrolled_at",
            "encrypted_seed",
        )
        // Fixed stripes keep in-process serialization bounded; hash collisions only
        // serialize callers, while the OS file lock enforces cross-process exclusion.
        private val PROCESS_LOCKS = Array(64) { Mutex() }
        private val json = Json

        internal fun identityFileName(server: String, userId: String): String =
            "device-identity-v1-${deviceIdentityStorageId(server, userId)}.json"
    }
}

private const val MAX_ENROLLED_AT_CHARS = 64
private const val MAX_MLS_SIGN_CONTENT_BYTES = 16 * 1024
private const val MAX_MLS_ENVELOPE_SIGN_CONTENT_BYTES = 18 * 1024
private const val MAX_MLS_SIGN_LABEL_BYTES = 63
private val MLS_LEAF_NODE_TBS_LABEL = "MLS 1.0 LeafNodeTBS".encodeToByteArray()
private val MLS_KEY_PACKAGE_TBS_LABEL = "MLS 1.0 KeyPackageTBS".encodeToByteArray()
private val MLS_FRAMED_CONTENT_TBS_LABEL = "MLS 1.0 FramedContentTBS".encodeToByteArray()
private val MLS_GROUP_INFO_TBS_LABEL = "MLS 1.0 GroupInfoTBS".encodeToByteArray()
private val MLS_KEY_PACKAGE_SIGN_LABELS = listOf(
    MLS_LEAF_NODE_TBS_LABEL,
    MLS_KEY_PACKAGE_TBS_LABEL,
)
private val MLS_PAIR_CREATE_SIGN_LABELS = listOf(
    MLS_LEAF_NODE_TBS_LABEL,
    MLS_FRAMED_CONTENT_TBS_LABEL,
    MLS_GROUP_INFO_TBS_LABEL,
)
private val MLS_PAIR_SEND_SIGN_LABELS = listOf(MLS_FRAMED_CONTENT_TBS_LABEL)
private val MLS_PAIR_ENVELOPE_SIGN_LABELS = listOf(MLS_FRAMED_CONTENT_TBS_LABEL)
private const val AAD_DOMAIN = "vault-device-identity-aad"

private data class MlsLength(val value: Int, val next: Int)

internal fun isValidMlsSignContent(message: ByteArray): Boolean =
    isValidMlsSignContent(message, MLS_KEY_PACKAGE_SIGN_LABELS, MAX_MLS_SIGN_CONTENT_BYTES)

internal fun isValidMlsPairCreateSignContent(message: ByteArray): Boolean =
    isValidMlsSignContent(message, MLS_PAIR_CREATE_SIGN_LABELS, MAX_MLS_SIGN_CONTENT_BYTES)

internal fun isValidMlsPairSendSignContent(message: ByteArray): Boolean =
    isValidMlsSignContent(message, MLS_PAIR_SEND_SIGN_LABELS, MAX_MLS_SIGN_CONTENT_BYTES)

internal fun isValidMlsPairEnvelopeSignContent(message: ByteArray): Boolean =
    isValidMlsSignContent(message, MLS_PAIR_ENVELOPE_SIGN_LABELS, MAX_MLS_ENVELOPE_SIGN_CONTENT_BYTES)

private fun isValidMlsSignContent(
    message: ByteArray,
    allowedLabels: List<ByteArray>,
    maxContentBytes: Int,
): Boolean {
    if (message.isEmpty() || message.size > maxContentBytes) return false
    return try {
        val labelLength = readMlsLength(message, 0, MAX_MLS_SIGN_LABEL_BYTES)
        val label = labelLength.value
        if (label <= 0 || label > MAX_MLS_SIGN_LABEL_BYTES) return false
        val contentLengthOffset = labelLength.next
        if (contentLengthOffset + label > message.size) return false
        val allowed = allowedLabels.any { allowedLabel ->
            label == allowedLabel.size && message.regionEquals(contentLengthOffset, allowedLabel)
        }
        if (!allowed) return false
        val contentLength = readMlsLength(
            message,
            contentLengthOffset + label,
            maxContentBytes,
        )
        if (contentLength.value <= 0) return false
        contentLength.next + contentLength.value == message.size
    } catch (_: IllegalArgumentException) {
        false
    }
}

private fun readMlsLength(message: ByteArray, offset: Int, maxValue: Int): MlsLength {
    if (offset < 0 || offset >= message.size) throw IllegalArgumentException("missing MLS length")
    val first = message[offset].toInt() and 0xff
    val prefix = first ushr 6
    val value: Int
    val consumed: Int
    when (prefix) {
        0 -> {
            value = first and 0x3f
            consumed = 1
        }
        1 -> {
            if (offset + 2 > message.size) throw IllegalArgumentException("truncated MLS length")
            value = ((first and 0x3f) shl 8) or (message[offset + 1].toInt() and 0xff)
            if (value < 64) throw IllegalArgumentException("non-canonical MLS length")
            consumed = 2
        }
        2 -> {
            if (offset + 4 > message.size) throw IllegalArgumentException("truncated MLS length")
            value = ((first and 0x3f) shl 24) or
                ((message[offset + 1].toInt() and 0xff) shl 16) or
                ((message[offset + 2].toInt() and 0xff) shl 8) or
                (message[offset + 3].toInt() and 0xff)
            if (value < 16_384) throw IllegalArgumentException("non-canonical MLS length")
            consumed = 4
        }
        else -> throw IllegalArgumentException("invalid MLS length prefix")
    }
    if (value > maxValue) throw IllegalArgumentException("MLS length too large")
    return MlsLength(value, offset + consumed)
}

private fun ByteArray.regionEquals(offset: Int, expected: ByteArray): Boolean {
    if (offset < 0 || offset + expected.size > size) return false
    for (index in expected.indices) {
        if (this[offset + index] != expected[index]) return false
    }
    return true
}

private fun corrupt(message: String, cause: Throwable? = null): DeviceIdentityCorruptException =
    DeviceIdentityCorruptException(message, cause)

private fun validateEnrolledAt(value: String): String {
    require(value.isNotEmpty() && value.length <= MAX_ENROLLED_AT_CHARS) {
        "invalid enrollment timestamp"
    }
    try {
        OffsetDateTime.parse(value)
    } catch (e: DateTimeParseException) {
        throw IllegalArgumentException("invalid enrollment timestamp", e)
    }
    return value
}

private fun isLowerHex64(value: String): Boolean =
    value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' }

private fun JsonObject.requireStringField(key: String): String {
    val element = this[key]
    if (element !is JsonPrimitive || !element.isString) throw corrupt("invalid device identity field: $key")
    return element.content
}

private fun decodeBase64Strict(value: String, field: String): ByteArray {
    if (value.isEmpty() || value.length % 4 != 0) throw corrupt("invalid base64 field: $field")
    for (character in value) {
        if (!(character in 'A'..'Z' || character in 'a'..'z' || character in '0'..'9' ||
                character == '+' || character == '/' || character == '=')
        ) {
            throw corrupt("invalid base64 field: $field")
        }
    }
    val padding = when {
        value.endsWith("==") -> 2
        value.endsWith('=') -> 1
        else -> 0
    }
    if (padding == 0) {
        if ('=' in value) throw corrupt("invalid base64 field: $field")
    } else if ('=' in value.substring(0, value.length - padding)) {
        throw corrupt("invalid base64 field: $field")
    }
    val bytes = try {
        Base64.getDecoder().decode(value)
    } catch (e: IllegalArgumentException) {
        throw corrupt("invalid base64 field: $field", e)
    }
    if (Base64.getEncoder().encodeToString(bytes) != value) throw corrupt("invalid base64 field: $field")
    return bytes
}

private fun associatedData(metadata: DeviceIdentityMetadata): ByteArray {
    val out = ByteArrayOutputStream()
    out.appendField(AAD_DOMAIN.encodeToByteArray())
    out.write(0)
    out.write(0)
    out.write(0)
    out.write(EncryptedFileDeviceIdentityStore.FORMAT_VERSION)
    out.appendField(metadata.server.encodeToByteArray())
    out.appendField(metadata.userId.encodeToByteArray())
    out.appendField(metadata.deviceId.encodeToByteArray())
    out.appendField(metadata.rawPublicKey())
    out.appendField(metadata.fingerprint.encodeToByteArray())
    out.appendField(metadata.state.wireValue.encodeToByteArray())
    val enrolledAt = metadata.enrolledAt
    if (enrolledAt == null) {
        out.write(0)
    } else {
        out.write(1)
        out.appendField(enrolledAt.encodeToByteArray())
    }
    return out.toByteArray()
}

private fun ByteArrayOutputStream.appendField(field: ByteArray) {
    val size = field.size
    write((size ushr 24) and 0xff)
    write((size ushr 16) and 0xff)
    write((size ushr 8) and 0xff)
    write(size and 0xff)
    write(field, 0, size)
}

internal fun deviceIdentityStorageId(server: String, userId: String): String {
    val domain = "vault-device-identity-storage-v1".encodeToByteArray()
    val serverBytes = server.encodeToByteArray()
    val userBytes = userId.encodeToByteArray()
    val material = ByteArray(domain.size + 4 + serverBytes.size + 4 + userBytes.size)
    var offset = 0
    domain.copyInto(material, offset)
    offset += domain.size
    offset = appendStorageField(material, offset, serverBytes)
    appendStorageField(material, offset, userBytes)
    return DeviceIdentityCrypto.sha256Hex(material)
}

private fun appendStorageField(output: ByteArray, offset: Int, field: ByteArray): Int {
    var position = offset
    output[position++] = (field.size ushr 24).toByte()
    output[position++] = (field.size ushr 16).toByte()
    output[position++] = (field.size ushr 8).toByte()
    output[position++] = field.size.toByte()
    field.copyInto(output, position)
    return position + field.size
}
