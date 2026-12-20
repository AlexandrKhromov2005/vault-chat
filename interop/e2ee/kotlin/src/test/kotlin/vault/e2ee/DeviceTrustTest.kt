package vault.e2ee

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import uniffi.vault_e2ee.TrustException
import uniffi.vault_e2ee.decodeDeviceLink
import uniffi.vault_e2ee.decodeDeviceList
import uniffi.vault_e2ee.trustAcceptAdd
import uniffi.vault_e2ee.trustAcceptRevokeOrUpdate
import uniffi.vault_e2ee.trustBootstrap

/**
 * Binding contract for the DeviceTrust UniFFI exports.
 * State is opaque canonical JSON text; vectors come from
 * test-vectors/device-identity.json without adding a JSON dependency.
 */
class DeviceTrustTest {
    private val vectorText = File(
        File(System.getProperty("vault.e2ee.vectors")).parentFile,
        "device-identity.json",
    ).readText()

    private fun stringField(name: String): String =
        Regex("\"$name\"\\s*:\\s*\"([^\"]+)\"").find(vectorText)!!.groupValues[1]

    private fun numberField(name: String): ULong =
        Regex("\"$name\"\\s*:\\s*(\\d+)").find(vectorText)!!.groupValues[1].toULong()

    private fun allFields(pattern: String): List<String> =
        Regex(pattern).findAll(vectorText).map { it.groupValues[1] }.toList()

    private val userId = stringField("user_id")
    private val oldDeviceId = stringField("old_device_id")
    private val newDeviceId = stringField("new_device_id")
    private val oldPublicKey = stringField("old_public_key")
    private val newPublicKey = stringField("new_public_key")
    private val challenge = stringField("challenge")
    private val oldSignature = stringField("old_signature")
    private val newSignature = stringField("new_signature")
    private val linkVersion = numberField("list_version")
    private val issuedAt = numberField("issued_at")
    private val expiresAt = numberField("expires_at")
    private val now = numberField("now")
    private val wireHexes = allFields("\"wire_hex\"\\s*:\\s*\"([0-9a-f]+)\"")
    private val linkHex = wireHexes[0]
    private val addListHex = wireHexes[1]
    private val revokeListHex = wireHexes[2]
    private val listVersions = allFields("\"version\"\\s*:\\s*(\\d+)").map { it.toULong() }
    private val addVersion = listVersions[0]
    private val revokeVersion = listVersions[1]
    private val listSignatures = allFields("\"signature\"\\s*:\\s*\"([0-9a-f]+)\"")

    private val oldEntry =
        """{"device_id":"$oldDeviceId","public_key":"$oldPublicKey","revoked":false}"""
    private val revokedOldEntry =
        """{"device_id":"$oldDeviceId","public_key":"$oldPublicKey","revoked":true}"""
    private val newEntry =
        """{"device_id":"$newDeviceId","public_key":"$newPublicKey","revoked":false}"""
    private val tombstone = """{"challenge":"$challenge","expires_at":$expiresAt}"""
    private val bootstrapV1 =
        """{"user_id":"$userId","version":1,"entries":[$oldEntry],"challenge_tombstones":[]}"""

    private fun flipLastByte(value: String): String =
        value.dropLast(2) + "%02x".format(value.takeLast(2).toInt(16) xor 1)

    private fun assertGenericTrustError(block: () -> Unit) {
        val error = assertFailsWith<TrustException.InvalidTrustOperation>(block = block)
        assertEquals("invalid trust operation", error.v1)
    }

    @Test
    fun decodesCanonicalLinkAndListVectors() {
        val expectedLink = """{"user_id":"$userId","old_device_id":"$oldDeviceId","new_device_id":"$newDeviceId","old_public_key":"$oldPublicKey","new_public_key":"$newPublicKey","list_version":$linkVersion,"challenge":"$challenge","issued_at":$issuedAt,"expires_at":$expiresAt,"old_signature":"$oldSignature","new_signature":"$newSignature"}"""
        assertEquals(expectedLink, decodeDeviceLink(linkHex))
        val expectedAddList = """{"user_id":"$userId","version":$addVersion,"entries":[$oldEntry,$newEntry],"signatures":[{"device_id":"$oldDeviceId","signature":"${listSignatures[0]}"},{"device_id":"$newDeviceId","signature":"${listSignatures[1]}"}]}"""
        assertEquals(expectedAddList, decodeDeviceList(addListHex))
        val expectedRevokeList = """{"user_id":"$userId","version":$revokeVersion,"entries":[$revokedOldEntry,$newEntry],"signatures":[{"device_id":"$newDeviceId","signature":"${listSignatures[2]}"}]}"""
        assertEquals(expectedRevokeList, decodeDeviceList(revokeListHex))
    }

    @Test
    fun canonicalBootstrapAddAndRevokeAreExact() {
        val stateV1 = trustBootstrap(bootstrapV1)
        assertEquals(bootstrapV1, stateV1)

        val stateV2 = trustAcceptAdd(stateV1, linkHex, addListHex, now)
        val expectedV2 = """{"user_id":"$userId","version":$addVersion,"entries":[$oldEntry,$newEntry],"challenge_tombstones":[$tombstone]}"""
        assertEquals(expectedV2, stateV2)

        val stateV3 = trustAcceptRevokeOrUpdate(stateV2, revokeListHex, now)
        val expectedV3 = """{"user_id":"$userId","version":$revokeVersion,"entries":[$revokedOldEntry,$newEntry],"challenge_tombstones":[$tombstone]}"""
        assertEquals(expectedV3, stateV3)
    }

    @Test
    fun rejectsRollbackReplaySignatureUserMalformedAndOversize() {
        val stateV1 = trustBootstrap(bootstrapV1)
        val stateV2 = trustAcceptAdd(stateV1, linkHex, addListHex, now)
        assertGenericTrustError { trustAcceptRevokeOrUpdate(stateV2, addListHex, now) }
        assertGenericTrustError { trustAcceptAdd(stateV2, linkHex, addListHex, now) }
        val stateV3 = trustAcceptRevokeOrUpdate(stateV2, revokeListHex, now)
        assertGenericTrustError { trustAcceptRevokeOrUpdate(stateV3, addListHex, now) }

        assertGenericTrustError { trustAcceptAdd(stateV1, flipLastByte(linkHex), addListHex, now) }
        assertGenericTrustError { trustAcceptAdd(stateV1, linkHex, flipLastByte(addListHex), now) }
        assertGenericTrustError { trustAcceptRevokeOrUpdate(stateV2, flipLastByte(revokeListHex), now) }

        val otherBootstrap = """{"user_id":"00000000-0000-4000-8000-0000000000ff","version":1,"entries":[$oldEntry],"challenge_tombstones":[]}"""
        val otherState = trustBootstrap(otherBootstrap)
        assertEquals(otherBootstrap, otherState)
        assertGenericTrustError { trustAcceptAdd(otherState, linkHex, addListHex, now) }

        assertGenericTrustError { trustBootstrap("synthetic-trust-secret") }
        assertGenericTrustError { trustAcceptAdd(stateV1, "zz", addListHex, now) }
        assertGenericTrustError { trustAcceptAdd(stateV1, linkHex, "zz", now) }
        assertGenericTrustError { trustAcceptRevokeOrUpdate(stateV1, "zz", now) }
        assertFailsWith<Exception> { decodeDeviceLink(linkHex.uppercase()) }
        assertFailsWith<Exception> { decodeDeviceList(addListHex.dropLast(2)) }
        assertFailsWith<Exception> { decodeDeviceLink(flipLastByte(linkHex)) }

        val oversizeState = " ".repeat(65536 * 4 + 1)
        val oversizeWire = "00".repeat(65536 + 1)
        assertFailsWith<Exception> { decodeDeviceLink(oversizeWire) }
        assertFailsWith<Exception> { decodeDeviceList(oversizeWire) }
        assertGenericTrustError { trustBootstrap(oversizeState) }
        assertGenericTrustError { trustAcceptAdd(oversizeState, linkHex, addListHex, now) }
        assertGenericTrustError { trustAcceptAdd(stateV1, linkHex, oversizeWire, now) }
        assertGenericTrustError { trustAcceptRevokeOrUpdate(stateV2, oversizeWire, now) }
    }
}
