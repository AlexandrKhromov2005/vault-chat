package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import io.github.alexandrkhromov2005.vaultchat.core.net.KeyPackagePublishRequest
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

internal class KeyPackagePublicationManager(
    private val server: String,
    private val accountId: String,
    private val subjectUserId: String,
    private val capturedSession: SessionState.SignedIn,
    private val sessions: SessionManager,
    private val identityStore: EncryptedFileDeviceIdentityStore,
    private val trust: DeviceTrustManager,
    private val journalForDevice: (String) -> KeyPackageJournal,
    private val checkSession: () -> Unit,
) {
    init {
        DeviceIdentityCrypto.requireCanonicalServer(server)
        DeviceIdentityCrypto.requireCanonicalUuid(accountId, "account ID")
        DeviceIdentityCrypto.requireCanonicalUuid(subjectUserId, "subject user ID")
        if (subjectUserId != accountId) {
            throw DeviceIdentityMismatchException("key packages are published only for the signed-in account")
        }
        if (capturedSession.server.toString() != server || capturedSession.userId != accountId) {
            throw DeviceIdentityUnauthenticatedException()
        }
    }

    suspend fun publishPending(ref: String) {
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
        val expectedScope = KeyPackageJournalStorage.scopeId(server, accountId, identity.deviceId)
        val journal = journalForDevice(identity.deviceId)
        if (journal.scopeId != expectedScope) throw KeyPackageJournalException()
        val wire = journal.readPendingWire(ref, versionLong) ?: throw DeviceTrustConflictException()
        try {
            checkSession()
            if (wire.isEmpty() || wire.size > KeyPackageJournal.MAX_WIRE_BYTES) {
                throw DeviceTrustException("invalid key package")
            }
            val wireHex = wire.toHexString()
            val digest = DeviceIdentityCrypto.sha256Hex(wire)
            val metadata = trust.keyPackageMetadata(capturedSession, identity.deviceId, wireHex)
            checkSession()
            val parsed = parseKeyPackageMetadata(metadata, digest)
            if (parsed.ref != ref || parsed.trustVersion != version) {
                throw DeviceTrustConflictException()
            }
            requireExactTrust(before)
            requireExactIdentity(identity)
            requireExactPendingWire(journal, ref, versionLong, wire)
            checkSession()
            val request = KeyPackagePublishRequest(
                wire = wireHex,
                trustVersion = version.toString(),
                notBefore = parsed.notBefore,
                notAfter = parsed.notAfter,
            )
            val published = sessions.authorized(capturedSession) {
                // authorized() may refresh credentials and retry after a 401.
                // Recheck local authorization before every actual HTTP attempt.
                requireExactTrust(before)
                requireExactIdentity(identity)
                requireExactPendingWire(journal, ref, versionLong, wire)
                checkSession()
                publishKeyPackage(it, identity.deviceId, ref, request)
            }.body
            requireExactTrust(before)
            requireExactIdentity(identity)
            requireExactPendingWire(journal, ref, versionLong, wire)
            checkSession()
            if (published.deviceId != identity.deviceId ||
                published.reference != ref ||
                published.wireDigest != digest ||
                published.trustVersion != version.toString() ||
                published.notBefore != parsed.notBefore ||
                published.notAfter != parsed.notAfter ||
                !isPositiveCanonicalDecimal(published.publishedAt)
            ) {
                throw DeviceTrustConflictException()
            }
        } finally {
            wire.fill(0)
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

    private suspend fun requireExactPendingWire(
        journal: KeyPackageJournal,
        ref: String,
        version: Long,
        expected: ByteArray,
    ) {
        checkSession()
        val current = journal.readPendingWire(ref, version) ?: throw DeviceTrustConflictException()
        try {
            if (!current.contentEquals(expected)) throw DeviceTrustConflictException()
        } finally {
            current.fill(0)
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

    private fun parseKeyPackageMetadata(metadata: String, expectedDigest: String): PublishedKeyPackageMetadata {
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
        val trustVersion = versionText.toULongOrNull()
            ?.takeIf { it > 0uL && it.toString() == versionText }
            ?: throw DeviceTrustConflictException()
        val (notBefore, notBeforeValue) = canonicalDecimal(obj["not_before"])
        val (notAfter, notAfterValue) = canonicalDecimal(obj["not_after"])
        if (notBeforeValue >= notAfterValue) throw DeviceTrustConflictException()
        val lastResort = obj["last_resort"] as? JsonPrimitive
            ?: throw DeviceTrustConflictException()
        if (lastResort.isString || lastResort.content != "false") {
            throw DeviceTrustConflictException()
        }
        for (key in listOf("wire_digest", "digest")) {
            val element = obj[key] ?: continue
            val text = (element as? JsonPrimitive)
                ?.takeIf { it.isString }
                ?.content
                ?: throw DeviceTrustConflictException()
            if (text != expectedDigest) throw DeviceTrustConflictException()
        }
        return PublishedKeyPackageMetadata(
            ref = ref,
            trustVersion = trustVersion,
            notBefore = notBefore,
            notAfter = notAfter,
        )
    }

    private fun canonicalDecimal(element: JsonElement?): Pair<String, ULong> {
        val text = (element as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.content
            ?: throw DeviceTrustConflictException()
        val value = text.toULongOrNull()
            ?.takeIf { it.toString() == text }
            ?: throw DeviceTrustConflictException()
        return text to value
    }

    private fun isPositiveCanonicalDecimal(text: String): Boolean {
        val value = text.toULongOrNull() ?: return false
        // Protobuf Timestamp maximum: 9999-12-31T23:59:59Z.
        return value in 1uL..253402300799uL && value.toString() == text
    }

    private data class PublishedKeyPackageMetadata(
        val ref: String,
        val trustVersion: ULong,
        val notBefore: String,
        val notAfter: String,
    )
}

internal fun keyPackagePublicationForSession(
    context: Context,
    sessions: SessionManager,
    session: SessionState.SignedIn,
    subject: String = session.userId,
): KeyPackagePublicationManager {
    val server = DeviceIdentityCrypto.requireCanonicalServer(session.server.toString())
    val account = DeviceIdentityCrypto.requireCanonicalUuid(session.userId, "user ID")
    val canonicalSubject = DeviceIdentityCrypto.requireCanonicalUuid(subject, "subject user ID")
    if (canonicalSubject != account) {
        throw DeviceIdentityMismatchException("key packages are published only for the signed-in account")
    }
    val api = SessionTrustApi(sessions, session)
    val checkSession = { api.assertCurrentSession(session) }
    val trust = trustForSession(context, sessions, session, canonicalSubject)
    val identityStore = DeviceIdentityStorage.forAccount(context, server, account)
    return KeyPackagePublicationManager(
        server = server,
        accountId = account,
        subjectUserId = canonicalSubject,
        capturedSession = session,
        sessions = sessions,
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
    )
}
