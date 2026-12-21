package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.net.*
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class TrustInteropTest {
    private val vector = Json.parseToJsonElement(File(requireNotNull(System.getProperty("vault.trust.vector"))).readText()).jsonObject
    private fun JsonObject.text(name: String) = getValue(name).jsonPrimitive.content
    private val account = vector.text("user_id")
    private val server = "https://vault.example"
    private val session = SessionState.SignedIn(ServerAddress.parse(server, false), account, "alice")
    private val link = vector.getValue("link").jsonObject
    private val list = vector.getValue("add_list").jsonObject
    private val now = vector.text("now").toULong()
    private val entries = list.getValue("entries").jsonArray
    private val state = """{"user_id":"$account","version":1,"entries":[${entries.first()}],"challenge_tombstones":[]}"""
    private val remote = DeviceTrustDto(account, 2, list.text("wire_hex"), link.text("wire_hex"), "2026-12-18T12:00:00Z")

    @Test fun realNativeSigningAndRecovery() = runBlocking {
        val dir = Files.createTempDirectory("vault-native").toFile()
        try {
            val identity = EncryptedFileDeviceIdentityStore(dir, server, account, SyntheticJceCipher(),
                random = object : SecureRandom() {
                    override fun nextBytes(bytes: ByteArray) = vector.text("old_signing_key").hexToByteArray().copyInto(bytes).let { Unit }
                },
                newDeviceId = { vector.text("old_device_id") },
            )
            val local = identity.create()
            identity.markRegistered(local.deviceId, local.publicKey, remote.updatedAt)
            val store = TrustStore(dir, server, account, account, SyntheticJceCipher())
            var sent = 0
            var mismatch = true
            val api = object : DeviceTrustApi {
                override fun isCurrentSession(session: SessionState.SignedIn) = true
                override suspend fun get(session: SessionState.SignedIn, userId: String) = remote
                override suspend fun publish(session: SessionState.SignedIn, request: DeviceTrustPublishRequest): DeviceTrustDto {
                    sent++
                    assertEquals(DeviceTrustPublishRequest(2, remote.listWire, remote.linkWire), request)
                    return if (mismatch) remote.copy(linkWire = null) else remote
                }
            }
            val manager = DeviceTrustManager(store, api, NativeTrust, IdentityTrustSigner(identity), server, account)
            assertEquals(2uL, manager.preview(session).version)
            assertNull(store.load().accepted)
            assertEquals(state, manager.bootstrap(session, state, now).stateJson)
            val peer = list.getValue("signatures").jsonArray.last().jsonObject
            val request = DeviceTrustPublicationRequest(
                JsonObject(list - "wire_hex" - "signatures").toString(),
                listOf(DeviceTrustSignature(peer.text("device_id"), peer.text("signature"))),
                JsonObject(link - "wire_hex" - "old_signature" - "new_signature").toString(),
                DeviceTrustLinkSignatures(newSignature = link.text("new_signature")), DeviceTrustLinkRole.OLD, now,
            )
            val forged = request.copy(peerLinkSignatures = DeviceTrustLinkSignatures(newSignature = "00".repeat(64)))
            assertTrue(runCatching { manager.publish(session, forged) }.isFailure)
            assertNull(store.load().pending)
            assertEquals(0, sent)
            assertTrue(runCatching { manager.publish(session, request) }.exceptionOrNull() is DeviceTrustConflictException)
            assertEquals(1uL, store.load().accepted?.version)
            assertEquals(remote.listWire, store.load().pending?.listWire)
            mismatch = false
            assertEquals(2uL, manager.retryPublication(session).version)
            assertEquals(2, sent)
            assertTrue(runCatching { manager.acceptAdd(session, remote.listWire, remote.linkWire!!, now) }.isFailure)
            val revoke = vector.getValue("revoke_list").jsonObject.text("wire_hex")
            assertEquals(3uL, manager.acceptRevokeOrUpdate(session, revoke, now).version)
            assertTrue(runCatching { manager.acceptRevokeOrUpdate(session, remote.listWire, now) }.isFailure)
            assertEquals(3uL, store.load().accepted?.version)
        } finally {
            dir.deleteRecursively()
        }
    }
}
