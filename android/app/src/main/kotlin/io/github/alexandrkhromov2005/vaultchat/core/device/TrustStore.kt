package io.github.alexandrkhromov2005.vaultchat.core.device

import io.github.alexandrkhromov2005.vaultchat.core.session.SessionCipher
import java.io.File

internal class TrustStore(
    private val root: File,
    server: String,
    account: String,
    subject: String,
    private val cipher: SessionCipher,
) : DeviceTrustStore {
    internal val file = File(root, "trust-${deviceIdentityStorageId(server, account)}-$subject")
    override suspend fun load() = DeviceTrustSnapshot(null, null)
    override suspend fun compareAndWrite(expected: DeviceTrustSnapshot, replacement: DeviceTrustSnapshot) = load()
}
