package vault.e2ee

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import uniffi.vault_e2ee.Addition
import uniffi.vault_e2ee.MlsSession

/**
 * Behavioral contract for the issue #199 opaque UniFFI MlsSession object
 * (tests only; the API is pending, so this file is Red until it lands).
 *
 * Expected API, mirroring the private Rust Participant in src/group.rs:
 *   MlsSession(deviceIdentityHex: String)   // 16-byte non-nil identity, hex
 *   createGroup(groupIdHex: String)         // 16-byte non-nil group id, hex
 *   keyPackage(): String                    // TLS KeyPackage, hex
 *   addRecipient(keyPackageHex: String): Addition(commit, welcome, ratchetTree) // hex
 *   joinGroup(expectedGroupIdHex, welcomeHex, ratchetTreeHex)
 *   createMessage(aadHex: String, plaintext: ByteArray): String // ciphertext hex
 *   decryptMessage(expectedAadHex: String, ciphertextHex: String): ByteArray
 *
 * The object must stay opaque: no Participant/signer/provider/group/key/MLS
 * state exports and no global mutable handle map; each instance owns its own
 * in-memory state. In-memory interop spike only, not durable storage.
 */
class MlsSessionTest {
    private val aliceDevice = "11".repeat(16)
    private val bobDevice = "22".repeat(16)
    private val groupId = "77".repeat(16)

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun unhex(value: String): ByteArray =
        ByteArray(value.length / 2) { value.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun aad(label: String): String = hex(label.toByteArray(Charsets.UTF_8))

    private fun containsBytes(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > haystack.size) return false
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }

    private fun withConnected(block: (MlsSession, MlsSession) -> Unit) {
        val alice = MlsSession(aliceDevice)
        val bob = MlsSession(bobDevice)
        try {
            alice.createGroup(groupId)
            val addition = alice.addRecipient(bob.keyPackage())
            assertTrue(addition.commit.isNotEmpty())
            assertTrue(addition.welcome.isNotEmpty())
            assertTrue(addition.ratchetTree.isNotEmpty())
            bob.joinGroup(groupId, addition.welcome, addition.ratchetTree)
            block(alice, bob)
        } finally {
            alice.destroy()
            bob.destroy()
        }
    }

    @Test
    fun realMlsMessagesWorkInBothDirections() {
        withConnected { alice, bob ->
            val plaintext = "hello bob from kotlin alice".toByteArray(Charsets.UTF_8)
            val first = alice.createMessage(aad("first-aad"), plaintext)
            val second = alice.createMessage(aad("second-aad"), plaintext)
            assertTrue(first.matches(Regex("[0-9a-f]+")))
            assertTrue(second.matches(Regex("[0-9a-f]+")))
            assertNotEquals(first, second)
            assertFalse(containsBytes(unhex(first), plaintext))
            assertFalse(containsBytes(unhex(second), plaintext))
            assertFalse(first.contains(hex(plaintext)))
            assertContentEquals(plaintext, bob.decryptMessage(aad("first-aad"), first))
            assertContentEquals(plaintext, bob.decryptMessage(aad("second-aad"), second))
            val reply = "hello alice from kotlin bob".toByteArray(Charsets.UTF_8)
            val replyCiphertext = bob.createMessage(aad("reply-aad"), reply)
            assertFalse(containsBytes(unhex(replyCiphertext), reply))
            assertContentEquals(reply, alice.decryptMessage(aad("reply-aad"), replyCiphertext))
        }
    }

    @Test
    fun wrongAadIsRejected() {
        withConnected { alice, bob ->
            val ciphertext = alice.createMessage(aad("actual-aad"), "content".toByteArray(Charsets.UTF_8))
            assertFailsWith<Exception> { bob.decryptMessage(aad("wrong-aad"), ciphertext) }
        }
    }

    @Test
    fun tamperedCiphertextIsRejected() {
        withConnected { alice, bob ->
            val ciphertext = alice.createMessage(aad("aad"), "authentic".toByteArray(Charsets.UTF_8))
            val tampered = unhex(ciphertext)
            tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
            assertFailsWith<Exception> { bob.decryptMessage(aad("aad"), hex(tampered)) }
        }
    }

    @Test
    fun replayIsRejected() {
        withConnected { alice, bob ->
            val plaintext = "once".toByteArray(Charsets.UTF_8)
            val ciphertext = alice.createMessage(aad("aad"), plaintext)
            assertContentEquals(plaintext, bob.decryptMessage(aad("aad"), ciphertext))
            assertFailsWith<Exception> { bob.decryptMessage(aad("aad"), ciphertext) }
        }
    }

    @Test
    fun sessionsOwnIndependentState() {
        val alice = MlsSession(aliceDevice)
        val bob = MlsSession(bobDevice)
        val carol = MlsSession("33".repeat(16))
        val dave = MlsSession("44".repeat(16))
        val twin = MlsSession(aliceDevice)
        try {
            alice.createGroup(groupId)
            val addition = alice.addRecipient(bob.keyPackage())
            bob.joinGroup(groupId, addition.welcome, addition.ratchetTree)
            carol.createGroup("88".repeat(16))
            val secondAddition = carol.addRecipient(dave.keyPackage())
            dave.joinGroup("88".repeat(16), secondAddition.welcome, secondAddition.ratchetTree)
            twin.createGroup("99".repeat(16))
            // Same identity hex must not alias a global handle: fresh keys per instance.
            assertNotEquals(alice.keyPackage(), twin.keyPackage())
            val ciphertext = alice.createMessage(aad("group-one"), "group one secret".toByteArray(Charsets.UTF_8))
            assertFailsWith<Exception> { carol.decryptMessage(aad("group-one"), ciphertext) }
            assertFailsWith<Exception> { dave.decryptMessage(aad("group-one"), ciphertext) }
            val later = alice.createMessage(aad("group-one-later"), "still works".toByteArray(Charsets.UTF_8))
            assertContentEquals("still works".toByteArray(Charsets.UTF_8), bob.decryptMessage(aad("group-one-later"), later))
            val secondGroupMessage = dave.createMessage(aad("group-two"), "group two secret".toByteArray(Charsets.UTF_8))
            assertContentEquals("group two secret".toByteArray(Charsets.UTF_8), carol.decryptMessage(aad("group-two"), secondGroupMessage))
        } finally {
            alice.destroy()
            bob.destroy()
            carol.destroy()
            dave.destroy()
            twin.destroy()
        }
    }

    @Test
    fun joinChecksExpectedGroupAndRejectsRejoin() {
        val alice = MlsSession(aliceDevice)
        val wrongGroup = MlsSession("66".repeat(16))
        val late = MlsSession("67".repeat(16))
        try {
            alice.createGroup(groupId)
            // Each join attempt uses its own fresh Add: a Welcome is never
            // retried after a failed join, since the used KeyPackage may
            // already be consumed.
            val firstAddition = alice.addRecipient(wrongGroup.keyPackage())
            assertFailsWith<Exception> { wrongGroup.joinGroup("99".repeat(16), firstAddition.welcome, firstAddition.ratchetTree) }
            val secondAddition = alice.addRecipient(late.keyPackage())
            late.joinGroup(groupId, secondAddition.welcome, secondAddition.ratchetTree)
            assertFailsWith<Exception> { late.joinGroup(groupId, secondAddition.welcome, secondAddition.ratchetTree) }
            val plaintext = "welcome late".toByteArray(Charsets.UTF_8)
            val ciphertext = alice.createMessage(aad("welcome-aad"), plaintext)
            assertContentEquals(plaintext, late.decryptMessage(aad("welcome-aad"), ciphertext))
            val reply = "hello alice from late".toByteArray(Charsets.UTF_8)
            val replyCiphertext = late.createMessage(aad("late-reply"), reply)
            assertContentEquals(reply, alice.decryptMessage(aad("late-reply"), replyCiphertext))
        } finally {
            alice.destroy()
            wrongGroup.destroy()
            late.destroy()
        }
    }

    @Test
    fun invalidInputsAreRejected() {
        assertFailsWith<Exception> { MlsSession("00".repeat(16)) }
        assertFailsWith<Exception> { MlsSession("") }
        assertFailsWith<Exception> { MlsSession("11".repeat(15)) }
        assertFailsWith<Exception> { MlsSession("11".repeat(17)) }
        assertFailsWith<Exception> { MlsSession("zz".repeat(16)) }
        val session = MlsSession("55".repeat(16))
        try {
            assertTrue(session.keyPackage().matches(Regex("[0-9a-f]+")))
            assertFailsWith<Exception> { session.createMessage(aad("aad"), "no group".toByteArray(Charsets.UTF_8)) }
            assertFailsWith<Exception> { session.decryptMessage(aad("aad"), "00") }
            assertFailsWith<Exception> { session.addRecipient("00") }
            assertFailsWith<Exception> { session.createGroup("00".repeat(16)) }
            assertFailsWith<Exception> { session.createGroup("7") }
            session.createGroup(groupId)
            assertFailsWith<Exception> { session.createGroup(groupId) }
            assertFailsWith<Exception> { session.createMessage("", "empty aad".toByteArray(Charsets.UTF_8)) }
            assertFailsWith<Exception> { session.createMessage(aad("aad"), ByteArray(0)) }
            assertFailsWith<Exception> { session.createMessage(aad("aad"), ByteArray(16 * 1024 + 1)) }
            assertFailsWith<Exception> { session.createMessage(hex(ByteArray(1025)), "oversized aad".toByteArray(Charsets.UTF_8)) }
            assertFailsWith<Exception> { session.addRecipient("") }
            assertFailsWith<Exception> { session.addRecipient("zz") }
            assertFailsWith<Exception> { session.addRecipient(hex(ByteArray(16 * 1024 + 1))) }
            assertFailsWith<Exception> { session.decryptMessage(aad("aad"), "zz") }
            assertFailsWith<Exception> { session.decryptMessage(aad("aad"), "00") }
            assertFailsWith<Exception> { session.decryptMessage(aad("aad"), hex(ByteArray(64 * 1024 + 1))) }
            assertFailsWith<Exception> { session.joinGroup(groupId, "", "00") }
        } finally {
            session.destroy()
        }
    }

    @Test
    fun maxPlaintextBudgetIsAccepted() {
        withConnected { alice, bob ->
            val plaintext = ByteArray(16 * 1024) { 0x61 }
            val ciphertext = alice.createMessage(aad("max-aad"), plaintext)
            assertContentEquals(plaintext, bob.decryptMessage(aad("max-aad"), ciphertext))
        }
    }

    @Test
    fun sessionSurfaceIsOpaque() {
        val allowed = setOf("createGroup", "keyPackage", "addRecipient", "joinGroup", "createMessage", "decryptMessage")
        val infrastructure = setOf(
            "close", "destroy", "equals", "hashCode", "toString",
            "getClass", "notify", "notifyAll", "wait",
        )
        val exposed = MlsSession::class.java.methods
            .filterNot { it.isSynthetic }
            .map { it.name }
            .filter { it !in infrastructure && !it.startsWith("uniffi") && !it.startsWith("callWithPointer$") }
            .toSet()
        assertEquals(allowed, exposed)
        assertEquals(
            setOf("commit", "welcome", "ratchetTree"),
            Addition::class.java.declaredFields
                .filterNot { java.lang.reflect.Modifier.isStatic(it.modifiers) }
                .map { it.name }
                .toSet(),
        )
    }
}
