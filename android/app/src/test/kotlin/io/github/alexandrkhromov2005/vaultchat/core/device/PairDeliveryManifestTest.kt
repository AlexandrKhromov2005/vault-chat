package io.github.alexandrkhromov2005.vaultchat.core.device

import org.junit.Assert.*
import org.junit.Test

class PairDeliveryManifestTest {
    @Test fun independentGoOpenSslVectorAndExactArtifactSignature() {
        val scope = PairDeliveryManifestScope(
            "11".repeat(32), "00000000-0000-4000-8000-0000000000a1",
            "00000000-0000-4000-8000-0000000000b1", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01", 3L, 7L, "ab".repeat(32), "cd".repeat(32),
        )
        val commit = "synthetic commit NOT MLS wire".encodeToByteArray()
        val welcome = "synthetic welcome NOT MLS wire".encodeToByteArray()
        val tree = "synthetic tree NOT MLS wire".encodeToByteArray()
        val digest = "7496cab59cd9edf15c09a29239a08d50c0d991e55d560f34a8319aeb63beb0ab"
        val ownerKey = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c".hexToByteArray()
        val signature = (
            "b72917a894372982e303116d8a895392c06be90a0ceb54abb2eafcd79f31e6fa88" +
                "db64919accb335d484d3ce7ae8d7968d39c310bf189655a92d7dd7b8ff1207"
            ).hexToByteArray()
        val statement = PairDeliveryManifest.statement(scope, commit, welcome, tree)
        assertEquals(356, statement.size)
        assertEquals(digest, DeviceIdentityCrypto.sha256Hex(statement))
        val input = PairDeliveryReadManifest(scope, digest, commit, welcome, tree, signature)
        val verified = PairDeliveryManifest.Verified.verify(input, ownerKey)
        assertEquals(PairDeliveryJoinBinding(scope.binding, digest, scope.ownerTrust), verified.binding)
        assertArrayEquals(welcome, verified.welcome)
        verified.wipe()
        assertTrue(verified.welcome.all { it == 0.toByte() })
        fun rejects(changed: PairDeliveryReadManifest) {
            try {
                PairDeliveryManifest.Verified.verify(changed, ownerKey)
                fail("modified owner manifest accepted")
            } catch (_: TrustedPairJoinException) {
                // expected
            }
        }
        rejects(input.copy(scope = scope.copy(binding = "12".repeat(32))))
        rejects(input.copy(scope = scope.copy(ownerTrust = 4L)))
        rejects(input.copy(scope = scope.copy(recipientTrust = 8L)))
        rejects(input.copy(scope = scope.copy(reference = "aa".repeat(32))))
        rejects(input.copy(scope = scope.copy(keyPackageWireDigest = "aa".repeat(32))))
        rejects(input.copy(manifestDigest = "aa".repeat(32)))
        rejects(input.copy(commit = tree))
        rejects(input.copy(welcome = byteArrayOf(1)))
        rejects(input.copy(ratchetTree = byteArrayOf(1)))
        rejects(input.copy(ownerSignature = signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }))
    }
}
