package vault.e2ee

import java.io.File
import kotlin.test.Test
import kotlin.test.assertTrue
import uniffi.vault_e2ee.verifyCryptoBasics
import uniffi.vault_e2ee.verifySecretTree

class InteropTest {
    @Test
    fun officialCryptoBasicsVectors() {
        val input = File(System.getProperty("vault.e2ee.vectors")).readText()
        assertTrue(verifyCryptoBasics(input) > 0u)
    }

    @Test
    fun officialSecretTreeVectors() {
        val input = File(System.getProperty("vault.e2ee.secret.tree.vectors")).readText()
        assertTrue(verifySecretTree(input) > 0u)
    }
}
