package vault.e2ee

import java.io.File
import kotlin.test.Test
import kotlin.test.assertTrue
import uniffi.vault_e2ee.verifyCryptoBasics

class InteropTest {
    @Test
    fun officialCryptoBasicsVectors() {
        val input = File(System.getProperty("vault.e2ee.vectors")).readText()
        assertTrue(verifyCryptoBasics(input) > 0u)
    }
}
