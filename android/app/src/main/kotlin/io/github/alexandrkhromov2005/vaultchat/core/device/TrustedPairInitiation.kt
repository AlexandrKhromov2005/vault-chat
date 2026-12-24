package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.NotRepeatable
import io.github.alexandrkhromov2005.vaultchat.core.net.TakeKeyPackageRequest
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import uniffi.vault_e2ee.PairSession
import uniffi.vault_e2ee.PairSessionException

private const val PAIR_INITIATION_MAX_COMMIT_BYTES = 64 * 1024
private const val PAIR_INITIATION_MAX_WELCOME_BYTES = 64 * 1024
private const val PAIR_INITIATION_MAX_RATCHET_TREE_BYTES = 128 * 1024
private const val PAIR_INITIATION_MAX_KEY_PACKAGE_BYTES = 16 * 1024
private const val PAIR_INITIATION_MAX_KEY_PACKAGE_HEX_CHARS = PAIR_INITIATION_MAX_KEY_PACKAGE_BYTES * 2
private const val PAIR_INITIATION_MAX_LIFETIME_SECONDS = 253402300799uL
private const val PAIR_INITIATION_NIL_UUID = "00000000-0000-0000-0000-000000000000"

internal class TrustedPairInitiationException : Exception("trusted pair initiation rejected")

/**
 * Android trusted pair owner initiation. The native pair session is
 * in-memory only; no handshake delivery, durable storage or UI wiring is
 * performed here.
 */
internal class TrustedPairInitiationManager(
    private val server: String,
    private val accountId: String,
    private val peerUserId: String,
    private val capturedSession: SessionState.SignedIn,
    private val sessions: SessionManager,
    private val identityStore: EncryptedFileDeviceIdentityStore,
    private val ownTrust: DeviceTrustManager,
    private val peerTrust: DeviceTrustManager,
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

    suspend fun initiate(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
    ): TrustedPairInitiationResult = initiateInternal(
        roomBound = false,
        roomId = roomId,
        peerDeviceId = peerDeviceId,
        groupId = groupId,
    )

    suspend fun initiateRoomBound(
        roomId: String,
        peerDeviceId: String,
        groupId: String,
    ): TrustedPairInitiationResult = initiateInternal(
        roomBound = true,
        roomId = roomId,
        peerDeviceId = peerDeviceId,
        groupId = groupId,
    )

    @Suppress("LongParameterList")
    private suspend fun initiateInternal(
        roomBound: Boolean,
        roomId: String,
        peerDeviceId: String,
        groupId: String,
    ): TrustedPairInitiationResult {
        requireCanonicalNonZeroUuid(roomId, "room ID")
        requireCanonicalNonZeroUuid(peerDeviceId, "peer device ID")
        requireCanonicalNonZeroUuid(groupId, "group ID")

        checkSession()
        val identity = identityStore.load() ?: throw DeviceIdentityMissingException()
        checkOwnIdentity(identity)
        checkSession()
        val own = ownTrust.status(capturedSession)
        val peer = peerTrust.status(capturedSession)
        val ownAccepted = validateAcceptedSnapshot(
            own,
            accountId,
            identity.deviceId,
            identity.publicKey.toHexString(),
        )
        val peerAccepted = validateAcceptedSnapshot(
            peer,
            peerUserId,
            peerDeviceId,
            expectedPublicKeyHex = null,
        )
        val peerVersion = peerAccepted.version.toString()

        // Recheck immediately before the one non-repeatable HTTP attempt.
        requireExactState(identity, own, peer)

        val response = sessions.authorizedOnce(capturedSession) {
            // authorizedOnce may pre-refresh credentials before this actual attempt.
            requireExactState(identity, own, peer)
            takeKeyPackage(it, roomId, TakeKeyPackageRequest(peerDeviceId, peerVersion), NotRepeatable)
        }.body

        // Recheck after response and before any native state is created.
        requireExactState(identity, own, peer)

        if (response.roomId != roomId ||
            response.userId != peerUserId ||
            response.deviceId != peerDeviceId ||
            response.trustVersion != peerVersion
        ) {
            throw TrustedPairInitiationException()
        }
        val ref = requireReference(response.reference)
        val wireHex = requireWireHex(response.wire)
        val (notBefore, notBeforeValue) = canonicalPositiveLifetime(response.notBefore)
        val (notAfter, notAfterValue) = canonicalPositiveLifetime(response.notAfter)
        if (notBeforeValue >= notAfterValue || notAfterValue - notBeforeValue > 28uL * 24uL * 3600uL) {
            throw TrustedPairInitiationException()
        }

        val wire = wireHex.hexToByteArray()
        try {
            if (wire.size !in 1..PAIR_INITIATION_MAX_KEY_PACKAGE_BYTES ||
                DeviceIdentityCrypto.sha256Hex(wire) != response.wireDigest
            ) {
                throw TrustedPairInitiationException()
            }

            val metadata = peerTrust.keyPackageMetadata(capturedSession, peerDeviceId, wireHex)
            validateKeyPackageMetadata(
                metadata = metadata,
                ref = ref,
                userId = peerUserId,
                deviceId = peerDeviceId,
                version = peerVersion,
                notBefore = notBefore,
                notAfter = notAfter,
            )

            // Recheck after response processing right before native creation.
            requireExactState(identity, own, peer)

            val created = try {
                if (roomBound) {
                    identityStore.createRoomBoundMlsPair(
                        identity,
                        ownAccepted.stateJson,
                        peerAccepted.stateJson,
                        peerUserId,
                        peerDeviceId,
                        groupId,
                        roomId,
                        wire,
                        checkSession,
                    )
                } else {
                    identityStore.createMlsPair(
                        identity,
                        ownAccepted.stateJson,
                        peerAccepted.stateJson,
                        peerUserId,
                        peerDeviceId,
                        groupId,
                        wire,
                        checkSession,
                    )
                }
            } catch (e: PairSessionException) {
                throw TrustedPairInitiationException()
            }
            var session: PairSession? = null
            var commit: ByteArray? = null
            var welcome: ByteArray? = null
            var ratchetTree: ByteArray? = null
            var handedOff = false
            try {
                val activeSession = created.session
                session = activeSession
                val commitBytes = created.commit
                commit = commitBytes
                val welcomeBytes = created.welcome
                welcome = welcomeBytes
                val ratchetTreeBytes = created.ratchetTree
                ratchetTree = ratchetTreeBytes

                requireBoundedHandshake(commitBytes, PAIR_INITIATION_MAX_COMMIT_BYTES)
                requireBoundedHandshake(welcomeBytes, PAIR_INITIATION_MAX_WELCOME_BYTES)
                requireBoundedHandshake(
                    ratchetTreeBytes,
                    PAIR_INITIATION_MAX_RATCHET_TREE_BYTES,
                )

                // Recheck after create and before returning ownership of the handle.
                requireExactState(identity, own, peer)
                if (roomBound) {
                    requireRoomBoundContext(
                        session = activeSession,
                        selfStateJson = ownAccepted.stateJson,
                        peerStateJson = peerAccepted.stateJson,
                        expectedRoomId = roomId,
                        expectedGroupId = groupId,
                        expectedSelfDeviceId = identity.deviceId,
                        reject = { throw TrustedPairInitiationException() },
                    )
                    requireExactState(identity, own, peer)
                }

                val receiver = TrustedPairReceiver(
                    native = activeSession,
                    selfStateJson = ownAccepted.stateJson,
                    peerStateJson = peerAccepted.stateJson,
                    checkState = { requireExactState(identity, own, peer) },
                    sendNative = { aad, plaintext ->
                        identityStore.sendMlsPair(
                            identity,
                            activeSession,
                            ownAccepted.stateJson,
                            peerAccepted.stateJson,
                            aad,
                            plaintext,
                            checkSession,
                        )
                    },
                    sendEnvelopeNative = { clientMessageId, plaintext ->
                        identityStore.sendMlsPairEnvelope(
                            identity,
                            activeSession,
                            ownAccepted.stateJson,
                            peerAccepted.stateJson,
                            clientMessageId,
                            plaintext,
                            checkSession,
                        )
                    },
                    roomBound = roomBound,
                )
                val result = TrustedPairInitiationResult(
                    roomId = roomId, groupId = groupId, peerUserId = peerUserId, peerDeviceId = peerDeviceId,
                    ref = ref,
                    commit = commitBytes,
                    welcome = welcomeBytes,
                    ratchetTree = ratchetTreeBytes,
                    receiver = receiver,
                )
                handedOff = true
                return result
            } finally {
                if (!handedOff) {
                    session?.let { destroyQuietly(it) }
                    commit?.fill(0)
                    welcome?.fill(0)
                    ratchetTree?.fill(0)
                }
            }
        } finally {
            wire.fill(0)
        }
    }

    private suspend fun requireExactState(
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
        targetDeviceId: String,
        expectedPublicKeyHex: String?,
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
        val root = try {
            Json.parseToJsonElement(accepted.stateJson).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            throw DeviceTrustConflictException()
        }
        val user = root["user_id"] as? JsonPrimitive
        if (user == null || !user.isString || user.content != expectedUserId) {
            throw DeviceTrustConflictException()
        }
        val stateVersion = root["version"] as? JsonPrimitive
        if (stateVersion == null || stateVersion.isString || stateVersion.content != version.toString()) {
            throw DeviceTrustConflictException()
        }
        val entries = root["entries"] as? JsonArray ?: throw DeviceTrustConflictException()
        var targetCount = 0
        var targetPublicKey: String? = null
        for (element in entries) {
            val entry = element as? JsonObject ?: throw DeviceTrustConflictException()
            val device = entry["device_id"] as? JsonPrimitive
            if (device == null || !device.isString) throw DeviceTrustConflictException()
            val deviceId = device.content
            if (!DeviceIdentityCrypto.isCanonicalUuid(deviceId) || deviceId == PAIR_INITIATION_NIL_UUID) {
                throw DeviceTrustConflictException()
            }
            val publicKey = entry["public_key"] as? JsonPrimitive
            if (publicKey == null || !publicKey.isString || !isLowerHex64(publicKey.content)) {
                throw DeviceTrustConflictException()
            }
            val revoked = entry["revoked"] as? JsonPrimitive
            if (revoked == null || revoked.isString ||
                (revoked.content != "true" && revoked.content != "false")
            ) {
                throw DeviceTrustConflictException()
            }
            if (deviceId == targetDeviceId) {
                targetCount++
                if (revoked.content != "false") throw DeviceTrustConflictException()
                targetPublicKey = publicKey.content
            }
        }
        if (targetCount != 1) throw DeviceTrustConflictException()
        val publicKey = targetPublicKey ?: throw DeviceTrustConflictException()
        if (expectedPublicKeyHex != null) {
            if (!isLowerHex64(expectedPublicKeyHex) || publicKey != expectedPublicKeyHex) {
                throw DeviceTrustConflictException()
            }
        }
        return accepted
    }

    private fun validateKeyPackageMetadata(
        metadata: String,
        ref: String,
        userId: String,
        deviceId: String,
        version: String,
        notBefore: String,
        notAfter: String,
    ) {
        val obj = try {
            Json.parseToJsonElement(metadata).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            throw TrustedPairInitiationException()
        }
        if (obj.requireStrictString("ref") != ref ||
            obj.requireStrictString("user_id") != userId ||
            obj.requireStrictString("device_id") != deviceId ||
            obj.requireStrictString("trust_version") != version ||
            obj.requireStrictString("not_before") != notBefore ||
            obj.requireStrictString("not_after") != notAfter
        ) {
            throw TrustedPairInitiationException()
        }
        val ciphersuite = obj["ciphersuite"] as? JsonPrimitive
        if (ciphersuite == null || ciphersuite.isString || ciphersuite.content != "1") {
            throw TrustedPairInitiationException()
        }
        val lastResort = obj["last_resort"] as? JsonPrimitive
        if (lastResort == null || lastResort.isString || lastResort.content != "false") {
            throw TrustedPairInitiationException()
        }
    }

    private fun requireCanonicalNonZeroUuid(value: String, label: String) {
        DeviceIdentityCrypto.requireCanonicalUuid(value, label)
        require(value != PAIR_INITIATION_NIL_UUID) { "invalid $label" }
    }

    private fun requireReference(ref: String): String {
        if (ref.length != 64 || ref.all { it == '0' } ||
            ref.any { it !in '0'..'9' && it !in 'a'..'f' }
        ) {
            throw TrustedPairInitiationException()
        }
        return ref
    }

    private fun requireWireHex(wire: String): String {
        if (wire.length !in 2..PAIR_INITIATION_MAX_KEY_PACKAGE_HEX_CHARS ||
            wire.length % 2 != 0 ||
            wire.any { it !in '0'..'9' && it !in 'a'..'f' }
        ) {
            throw TrustedPairInitiationException()
        }
        return wire
    }

    private fun canonicalPositiveLifetime(value: String): Pair<String, ULong> {
        val parsed = value.toULongOrNull()
            ?.takeIf { it in 1uL..PAIR_INITIATION_MAX_LIFETIME_SECONDS && it.toString() == value }
            ?: throw TrustedPairInitiationException()
        return value to parsed
    }

    private fun requireBoundedHandshake(bytes: ByteArray, max: Int) {
        if (bytes.isEmpty() || bytes.size > max) {
            throw TrustedPairInitiationException()
        }
    }

    private fun isLowerHex64(value: String): Boolean =
        value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' }

    private fun destroyQuietly(session: PairSession) {
        runCatching { session.destroy() }
    }
}

private fun JsonObject.requireStrictString(name: String): String {
    val primitive = this[name] as? JsonPrimitive ?: throw TrustedPairInitiationException()
    if (!primitive.isString) throw TrustedPairInitiationException()
    return primitive.content
}

internal class TrustedPairInitiationResult internal constructor(
    val roomId: String,
    val groupId: String,
    val peerUserId: String,
    val peerDeviceId: String,
    val ref: String,
    val commit: ByteArray,
    val welcome: ByteArray,
    val ratchetTree: ByteArray,
    val receiver: TrustedPairReceiver,
) {
    suspend fun close() {
        try {
            withContext(NonCancellable) { receiver.close() }
        } finally {
            commit.fill(0)
            welcome.fill(0)
            ratchetTree.fill(0)
        }
    }
}
