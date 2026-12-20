package io.github.alexandrkhromov2005.vaultchat.core.device

import android.content.Context
import io.github.alexandrkhromov2005.vaultchat.core.session.KeystoreSessionCipher
import java.io.File

/**
 * Android storage wiring for device identities: one file per canonical
 * server/account under the no-backup directory, encrypted under a distinct
 * Keystore alias per account.
 */
object DeviceIdentityStorage {
    private const val DIRECTORY_NAME = "device-identity"
    private const val KEY_ALIAS_PREFIX = "vault-chat-device-"

    fun directory(context: Context): File = File(context.noBackupFilesDir, DIRECTORY_NAME)

    fun keyAlias(server: String, userId: String): String {
        val canonicalServer = DeviceIdentityCrypto.requireCanonicalServer(server)
        val canonicalUserId = DeviceIdentityCrypto.requireCanonicalUuid(userId, "user ID")
        return KEY_ALIAS_PREFIX + deviceIdentityStorageId(canonicalServer, canonicalUserId)
    }

    fun forAccount(context: Context, server: String, userId: String): EncryptedFileDeviceIdentityStore =
        EncryptedFileDeviceIdentityStore(
            rootDir = directory(context),
            server = server,
            userId = userId,
            cipher = KeystoreSessionCipher(keyAlias(server, userId)),
        )
}
