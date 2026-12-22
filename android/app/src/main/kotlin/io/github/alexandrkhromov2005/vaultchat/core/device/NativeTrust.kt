package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState.SignedIn
import io.github.alexandrkhromov2005.vaultchat.core.session.KeystoreSessionCipher
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustDto
import io.github.alexandrkhromov2005.vaultchat.core.net.DeviceTrustPublishRequest
import io.github.alexandrkhromov2005.vaultchat.core.net.NotRepeatable
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import uniffi.vault_e2ee.*

internal object NativeTrust : DeviceTrustEngine {
    override fun decodeList(wire: String) = decodeDeviceList(wire)
    override fun decodeLink(wire: String) = decodeDeviceLink(wire)
    override fun bootstrap(stateJson: String) = trustBootstrap(stateJson)
    override fun acceptAdd(stateJson: String, linkWire: String, listWire: String, now: ULong) =
        trustAcceptAdd(stateJson, linkWire, listWire, now)
    override fun acceptRevokeOrUpdate(stateJson: String, listWire: String, now: ULong) =
        trustAcceptRevokeOrUpdate(stateJson, listWire, now)
    override fun listSigningPayload(unsignedJson: String) = deviceListSigningPayload(unsignedJson)
    override fun linkSigningPayload(unsignedJson: String) = deviceLinkSigningPayload(unsignedJson)
    override fun assembleList(signedJson: String) = deviceListAssemble(signedJson)
    override fun assembleLink(signedJson: String) = deviceLinkAssemble(signedJson)
    override fun encodeList(signedJson: String) = encodeDeviceList(signedJson)
    override fun encodeLink(signedJson: String) = encodeDeviceLink(signedJson)
    override fun keyPackageMetadata(
        stateJson: String,
        expectedUserId: String,
        expectedDeviceId: String,
        keyPackageHex: String,
        now: ULong,
    ) = uniffi.vault_e2ee.keyPackageMetadata(
        stateJson,
        expectedUserId,
        expectedDeviceId,
        keyPackageHex,
        now,
    )
}

internal class IdentityTrustSigner(private val store: EncryptedFileDeviceIdentityStore) : DeviceTrustIdentitySigner {
    override suspend fun registeredIdentity() = store.load() ?: throw DeviceIdentityMissingException()
    override suspend fun sign(identity: DeviceIdentityMetadata, payload: ByteArray): ByteArray =
        store.signTrust(identity, payload)
}

internal class SessionTrustApi(
    private val sessions: SessionManager,
    private val captured: SignedIn,
) : DeviceTrustApi {
    override fun isCurrentSession(session: SignedIn) = session === captured && sessions.state.value === captured

    override suspend fun get(session: SignedIn, userId: String): DeviceTrustDto {
        assertCurrentSession(session)
        return sessions.authorized(session) { deviceTrust(it, userId) }.body
    }

    override suspend fun publish(session: SignedIn, request: DeviceTrustPublishRequest): DeviceTrustDto {
        assertCurrentSession(session)
        return sessions.authorized(session) { publishTrust(it, request, NotRepeatable) }.body
    }
}

internal fun trustForSession(
    context: android.content.Context,
    sessions: SessionManager,
    session: SignedIn,
    subject: String,
): DeviceTrustManager {
    val server = session.server.toString()
    val account = session.userId
    val api = SessionTrustApi(sessions, session)
    val cipher = KeystoreSessionCipher("vault-chat-trust-" + deviceIdentityStorageId(server, account))
    val store = TrustStore(java.io.File(context.noBackupFilesDir, "device-trust"), server, account, subject, cipher) {
        api.assertCurrentSession(session)
    }
    val signer = IdentityTrustSigner(DeviceIdentityStorage.forAccount(context, server, account))
    return DeviceTrustManager(store, api, NativeTrust, signer, server, account, subject)
}
