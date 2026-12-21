package io.github.alexandrkhromov2005.vaultchat.core.device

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
}

internal class IdentityTrustSigner(private val store: EncryptedFileDeviceIdentityStore) : DeviceTrustIdentitySigner {
    override suspend fun registeredIdentity() = store.load() ?: throw DeviceIdentityMissingException()
    override suspend fun sign(identity: DeviceIdentityMetadata, payload: ByteArray): ByteArray =
        throw DeviceIdentityMismatchException()
}
