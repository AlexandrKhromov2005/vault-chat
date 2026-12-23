package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.io.File
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

internal data class KeyPackageIssueResult(
    val wire: ByteArray,
    val ref: String,
) {
    val reference: String get() = ref

    override fun equals(other: Any?): Boolean =
        other is KeyPackageIssueResult && ref == other.ref && wire.contentEquals(other.wire)

    override fun hashCode(): Int = 31 * wire.contentHashCode() + ref.hashCode()
}

internal class KeyPackageIssuanceManager(
    private val server: String,
    private val accountId: String,
    private val subjectUserId: String,
    private val capturedSession: SessionState.SignedIn,
    private val identityStore: EncryptedFileDeviceIdentityStore,
    private val trust: DeviceTrustManager,
    private val journalForDevice: (String) -> KeyPackageJournal,
    private val wrappingKeyStoreForDevice: (String, File) -> KeyPackageWrappingKeyStore,
    private val checkSession: () -> Unit,
) {
    init {
        DeviceIdentityCrypto.requireCanonicalServer(server)
        DeviceIdentityCrypto.requireCanonicalUuid(accountId, "account ID")
        DeviceIdentityCrypto.requireCanonicalUuid(subjectUserId, "subject user ID")
        if (subjectUserId != accountId) {
            throw DeviceIdentityMismatchException("key packages are issued only for the signed-in account")
        }
        if (capturedSession.server.toString() != server || capturedSession.userId != accountId) {
            throw DeviceIdentityUnauthenticatedException()
        }
    }

    suspend fun issue(): KeyPackageIssueResult = issueInternal()

    private suspend fun issueInternal(): KeyPackageIssueResult {
        checkSession()
        val before = trust.status(capturedSession)
        checkSession()
        val accepted = before.accepted ?: throw DeviceTrustConflictException()
        if (before.pending != null) throw DeviceTrustConflictException()
        val version = accepted.version
        if (version == 0uL || version > Long.MAX_VALUE.toULong()) {
            throw DeviceTrustConflictException()
        }
        val versionLong = version.toLong()
        val identity = identityStore.load() ?: throw DeviceIdentityMissingException()
        checkOwnIdentity(identity)
        checkSession()
        val scope = deviceIdentityStorageId(server, accountId).hexToByteArray()
        val journal = journalForDevice(identity.deviceId)
        val wrappingKeys = wrappingKeyStoreForDevice(identity.deviceId, journal.databaseFile)
        var committedWire: ByteArray? = null
        var committedRef: String? = null
        try {
            committedRef = wrappingKeys.withKey { wrappingKey ->
                checkSession()
                val issued = identityStore.issueMlsKeyPackage(
                    identity = identity,
                    stateJson = accepted.stateJson,
                    scope = scope,
                    wrappingKey = wrappingKey,
                    checkSession = checkSession,
                )
                try {
                    checkSession()
                    if (issued.wire.isEmpty() || issued.wire.size > KeyPackageJournal.MAX_WIRE_BYTES) {
                        throw DeviceTrustException("invalid key package")
                    }
                    val wireHex = issued.wire.toHexString()
                    val metadata = trust.keyPackageMetadata(capturedSession, identity.deviceId, wireHex)
                    checkSession()
                    val (metadataRef, metadataVersion) = parseIssuedMetadata(metadata)
                    if (issued.trustVersion != version.toString() ||
                        metadataVersion != version ||
                        metadataRef != issued.reference
                    ) {
                        throw DeviceTrustConflictException()
                    }
                    requireExactTrust(before)
                    requireExactIdentity(identity)
                    checkSession()
                    journal.retireObsolete(versionLong)
                    journal.putPending(
                        ref = metadataRef,
                        wire = issued.wire,
                        sealed = issued.sealed,
                        trustVersion = versionLong,
                    )
                    requireExactTrust(before)
                    requireExactIdentity(identity)
                    checkSession()
                    committedWire = issued.wire.copyOf()
                    metadataRef
                } finally {
                    issued.wire.fill(0)
                    issued.sealed.fill(0)
                }
            }
            requireExactTrust(before)
            requireExactIdentity(identity)
            checkSession()
            val wire = committedWire ?: throw DeviceTrustConflictException()
            val ref = committedRef ?: throw DeviceTrustConflictException()
            committedWire = null
            return KeyPackageIssueResult(wire, ref)
        } catch (e: Throwable) {
            committedWire?.fill(0)
            throw e
        }
    }

    private suspend fun requireExactTrust(expected: DeviceTrustSnapshot) {
        checkSession()
        if (trust.status(capturedSession) != expected) throw DeviceTrustConflictException()
        checkSession()
    }

    private suspend fun requireExactIdentity(expected: DeviceIdentityMetadata) {
        checkSession()
        val current = identityStore.load() ?: throw DeviceIdentityMismatchException()
        if (current != expected) throw DeviceIdentityMismatchException()
        checkOwnIdentity(current)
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

    private fun parseIssuedMetadata(metadata: String): Pair<String, ULong> {
        val obj = try {
            Json.parseToJsonElement(metadata).jsonObject
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            throw DeviceTrustConflictException()
        }
        val ref = (obj["ref"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.content
            ?.takeIf { value ->
                value.length == 64 &&
                    value.any { it != '0' } &&
                    value.all { it in '0'..'9' || it in 'a'..'f' }
            }
            ?: throw DeviceTrustConflictException()
        val versionText = (obj["trust_version"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.content
            ?: throw DeviceTrustConflictException()
        val version = versionText.toULongOrNull()
            ?.takeIf { it > 0uL && it.toString() == versionText }
            ?: throw DeviceTrustConflictException()
        val lastResort = obj["last_resort"] as? JsonPrimitive
            ?: throw DeviceTrustConflictException()
        if (lastResort.isString || lastResort.content != "false") {
            throw DeviceTrustConflictException()
        }
        return ref to version
    }
}

internal fun keyPackageIssuanceForSession(
    context: Context,
    sessions: SessionManager,
    session: SessionState.SignedIn,
    subject: String = session.userId,
): KeyPackageIssuanceManager {
    val server = DeviceIdentityCrypto.requireCanonicalServer(session.server.toString())
    val account = DeviceIdentityCrypto.requireCanonicalUuid(session.userId, "user ID")
    val canonicalSubject = DeviceIdentityCrypto.requireCanonicalUuid(subject, "subject user ID")
    if (canonicalSubject != account) {
        throw DeviceIdentityMismatchException("key packages are issued only for the signed-in account")
    }
    val api = SessionTrustApi(sessions, session)
    val checkSession = { api.assertCurrentSession(session) }
    val trust = trustForSession(context, sessions, session, canonicalSubject)
    val identityStore = DeviceIdentityStorage.forAccount(context, server, account)
    return KeyPackageIssuanceManager(
        server = server,
        accountId = account,
        subjectUserId = canonicalSubject,
        capturedSession = session,
        identityStore = identityStore,
        trust = trust,
        checkSession = checkSession,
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
    )
}
