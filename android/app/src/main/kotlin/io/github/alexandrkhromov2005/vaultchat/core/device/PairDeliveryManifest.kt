package io.github.alexandrkhromov2005.vaultchat.core.device

import java.nio.ByteBuffer
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

/** Exact public binding metadata; never proof of delivery or native state. */
internal data class PairDeliveryJoinBinding(
    val binding: String,
    val manifestDigest: String,
    val ownerTrust: Long,
)

internal data class PairDeliveryManifestScope(
    val binding: String,
    val roomId: String,
    val groupId: String,
    val ownerUserId: String,
    val ownerDeviceId: String,
    val recipientUserId: String,
    val recipientDeviceId: String,
    val ownerTrust: Long,
    val recipientTrust: Long,
    val reference: String,
    val keyPackageWireDigest: String,
)

internal data class PairDeliveryReadManifest(
    val scope: PairDeliveryManifestScope,
    val manifestDigest: String,
    val commit: ByteArray,
    val welcome: ByteArray,
    val ratchetTree: ByteArray,
    val ownerSignature: ByteArray,
)

internal object PairDeliveryManifest {
    const val INITIAL_EPOCH = 1uL
    private const val COMMIT_LIMIT = 128 * 1024
    private const val WELCOME_LIMIT = 64 * 1024
    private const val TREE_LIMIT = 128 * 1024

    private fun reject(): Nothing = throw TrustedPairJoinException()
    internal fun digest(value: String, nonzero: Boolean = true): ByteArray {
        if (value.length != 64 || value.any { it !in '0'..'9' && it !in 'a'..'f' } ||
            (nonzero && value.all { it == '0' })
        ) reject()
        return value.hexToByteArray()
    }

    private fun uuid(value: String): ByteArray {
        if (!DeviceIdentityCrypto.isCanonicalUuid(value)) reject()
        return value.replace("-", "").hexToByteArray()
    }

    private fun artifact(bytes: ByteArray, max: Int): ByteArray {
        if (bytes.size !in 1..max) reject()
        return ByteBuffer.allocate(4).putInt(bytes.size).array() + MessageDigest.getInstance("SHA-256").digest(bytes)
    }

    /** Exact canonical Go/Auth manifest-v1 transcript, initial epoch fixed to 1. */
    fun statement(
        scope: PairDeliveryManifestScope,
        commit: ByteArray,
        welcome: ByteArray,
        tree: ByteArray,
    ): ByteArray {
        if (scope.ownerTrust <= 0L || scope.recipientTrust <= 0L ||
            scope.ownerUserId == scope.recipientUserId || scope.ownerDeviceId == scope.recipientDeviceId
        ) reject()
        return "vault-chat/mls-pair-manifest/v1".encodeToByteArray() + byteArrayOf(0) +
            digest(scope.binding) + uuid(scope.roomId) + uuid(scope.groupId) +
            uuid(scope.ownerUserId) + uuid(scope.ownerDeviceId) + uuid(scope.recipientUserId) +
            uuid(scope.recipientDeviceId) + ByteBuffer.allocate(24).putLong(scope.ownerTrust)
            .putLong(scope.recipientTrust).putLong(INITIAL_EPOCH.toLong()).array() +
            digest(scope.reference) + digest(scope.keyPackageWireDigest, nonzero = false) +
            artifact(commit, COMMIT_LIMIT) + artifact(welcome, WELCOME_LIMIT) + artifact(tree, TREE_LIMIT)
    }

    /** The caller supplies the currently accepted, independently authenticated trust snapshot. */
    fun activeDeviceKey(accepted: DeviceTrustAccepted, account: String, device: String): ByteArray {
        if (accepted.version == 0uL || accepted.version > Long.MAX_VALUE.toULong() ||
            accepted.stateJson.length !in 1..DEVICE_TRUST_MAX_JSON_BYTES
        ) reject()
        val root = try {
            Json.parseToJsonElement(accepted.stateJson).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            reject()
        }
        val user = root["user_id"] as? JsonPrimitive ?: reject()
        val version = root["version"] as? JsonPrimitive ?: reject()
        if (!user.isString || user.content != account || version.isString || version.content != accepted.version.toString()) reject()
        val entries = root["entries"] as? JsonArray ?: reject()
        val seen = HashSet<String>()
        var key: ByteArray? = null
        for (element in entries) {
            val entry = element as? JsonObject ?: reject()
            val id = entry["device_id"] as? JsonPrimitive ?: reject()
            val public = entry["public_key"] as? JsonPrimitive ?: reject()
            val revoked = entry["revoked"] as? JsonPrimitive ?: reject()
            if (!id.isString || !DeviceIdentityCrypto.isCanonicalUuid(id.content) || !seen.add(id.content) ||
                !public.isString || revoked.isString || revoked.content !in setOf("true", "false")
            ) reject()
            val candidate = digest(public.content)
            if (id.content == device) {
                if (revoked.content != "false") reject()
                key = candidate
            }
        }
        return key ?: reject()
    }

    /** Bounded copies prevent mutable transport aliases during native installation. */
    internal class Verified private constructor(
        val binding: PairDeliveryJoinBinding,
        val scope: PairDeliveryManifestScope,
        val welcome: ByteArray,
        val tree: ByteArray,
    ) {
        fun wipe() {
            welcome.fill(0)
            tree.fill(0)
        }

        companion object {
            fun verify(input: PairDeliveryReadManifest, ownerKey: ByteArray): Verified {
                if (input.commit.size !in 1..COMMIT_LIMIT || input.welcome.size !in 1..WELCOME_LIMIT ||
                    input.ratchetTree.size !in 1..TREE_LIMIT || input.ownerSignature.size != 64
                ) reject()
                val commit = input.commit.copyOf()
                val welcome = input.welcome.copyOf()
                val tree = input.ratchetTree.copyOf()
                val signature = input.ownerSignature.copyOf()
                var retained = false
                try {
                    val statement = statement(input.scope, commit, welcome, tree)
                    digest(input.manifestDigest)
                    if (DeviceIdentityCrypto.sha256Hex(statement) != input.manifestDigest ||
                        !DeviceIdentityCrypto.verifyMessage(ownerKey, statement, signature)
                    ) reject()
                    val exact = PairDeliveryJoinBinding(input.scope.binding, input.manifestDigest, input.scope.ownerTrust)
                    retained = true
                    return Verified(exact, input.scope, welcome, tree)
                } finally {
                    commit.fill(0)
                    signature.fill(0)
                    if (!retained) {
                        welcome.fill(0)
                        tree.fill(0)
                    }
                }
            }
        }
    }
}
