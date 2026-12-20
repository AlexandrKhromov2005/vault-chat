package vault.e2ee

import java.io.File
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail
import uniffi.vault_e2ee.MlsSession

/**
 * Committed Node/Kotlin cross-client acceptance scenario for issue #199
 * (tests only). Exercises both directions of Add/Welcome generation against
 * the opaque MlsSession API in both bindings.
 *
 * A live Alice session runs in Node against the WASM build
 * (cross_client_alice.mjs; build it with
 * `wasm-pack build --dev --target nodejs --out-dir pkg` per ADR 0012).
 * Bob is created here through the UniFFI MlsSession object. Bob supplies his
 * key package, receives Welcome/ratchet tree/ciphertext, joins and decrypts,
 * then sends a Bob ciphertext reply which the SAME live Alice session
 * decrypts (WASM generates Add/Welcome, Kotlin joins).
 *
 * The same Node process then hosts a second WASM session (the joiner) for a
 * Kotlin-owned group: Kotlin creates the group and generates the
 * Add/Welcome/ratchet tree, the WASM joiner joins, and they exchange
 * ciphertext both ways (Kotlin generates Add/Welcome, WASM joins).
 *
 * Wire protocol: one line per message, single-space delimited, all payloads
 * lowercase hex (plaintext bytes are hex-encoded UTF-8). No JSON.
 *   (startup)               -> READY
 *   ADD <bob key package>   -> ADDITION <commit> <welcome> <ratchet tree>
 *   SEND <aad> <plaintext>  -> CIPHERTEXT <ciphertext>
 *   RECV <aad> <ciphertext> -> PLAINTEXT <plaintext>
 *   JOINER_NEW <device>     -> JOINER_READY
 *   JOINER_KP               -> JOINER_KEY_PACKAGE <key package>
 *   JOINER_JOIN <group> <welcome> <ratchet tree> -> JOINER_JOINED
 *   JOINER_SEND <aad> <plaintext>  -> JOINER_CIPHERTEXT <ciphertext>
 *   JOINER_RECV <aad> <ciphertext> -> JOINER_PLAINTEXT <plaintext>
 *   QUIT                    -> exit 0
 *   ERROR <reason>          -> exit 1
 * Only public MLS objects and synthetic test plaintext cross the wire; no private state is exported.
 * Every wait is bounded and the single Node child is always cleaned up. Fixed
 * synthetic identities are shared with cross_client_alice.mjs. The interop
 * root is derived from the existing vault.e2ee.vectors system property, so no
 * Gradle changes are needed; `node` (pinned per CONTRIBUTING) is on PATH.
 */
class CrossClientAcceptanceTest {
    private val bobDevice = "22".repeat(16)
    private val groupId = "77".repeat(16)
    private val kotlinOwnerDevice = "33".repeat(16)
    private val joinerDevice = "44".repeat(16)
    private val secondGroupId = "88".repeat(16)

    private companion object {
        const val EOF = "\u0000EOF"
        const val LINE_TIMEOUT_SECONDS = 30L
    }

    @Test
    fun wasmAndKotlinExchangeMessagesInBothGroupRoles() {
        val interopRoot = File(System.getProperty("vault.e2ee.vectors")).parentFile.parentFile
        val script = File(interopRoot, "cross_client_alice.mjs")
        assertTrue(script.isFile, "missing cross-client script: $script")
        val process = ProcessBuilder("node", script.absolutePath)
            .directory(interopRoot)
            .redirectError(ProcessBuilder.Redirect.INHERIT)
            .start()
        val lines = LinkedBlockingQueue<String>()
        val reader = Thread {
            try {
                process.inputStream.bufferedReader(Charsets.UTF_8).use { stream ->
                    while (true) {
                        val line = stream.readLine() ?: break
                        lines.put(line)
                    }
                }
            } catch (_: Exception) {
                // Stream closed or child destroyed; report EOF to the test.
            } finally {
                lines.put(EOF)
            }
        }
        reader.isDaemon = true
        reader.start()
        var bob: MlsSession? = null
        try {
            assertEquals(emptyList<String>(), expect(lines, "READY"))
            bob = MlsSession(bobDevice)
            send(process, "ADD ${bob.keyPackage()}")
            val addition = expectFields(lines, "ADDITION", 3)
            bob.joinGroup(groupId, addition[1], addition[2])

            val plaintext = "hello bob from wasm alice".toByteArray(Charsets.UTF_8)
            val messageAad = aad("cross-client-aad-1")
            send(process, "SEND $messageAad ${hex(plaintext)}")
            val ciphertext = expectFields(lines, "CIPHERTEXT", 1)[0]
            assertFalse(ciphertext.contains(hex(plaintext)), "ciphertext must not embed plaintext")
            assertContentEquals(plaintext, bob.decryptMessage(messageAad, ciphertext))

            val reply = "hello alice from kotlin bob".toByteArray(Charsets.UTF_8)
            val replyAad = aad("cross-client-reply")
            val replyCiphertext = bob.createMessage(replyAad, reply)
            send(process, "RECV $replyAad $replyCiphertext")
            val decryptedReply = expectFields(lines, "PLAINTEXT", 1)[0]
            assertContentEquals(reply, unhex(decryptedReply))

            // Second group owned by Kotlin: Kotlin generates the
            // Add/Welcome/ratchet tree, a WASM joiner (a second session in the
            // same Node process) joins, and they exchange ciphertext both ways.
            val kotlinOwner = MlsSession(kotlinOwnerDevice)
            try {
                kotlinOwner.createGroup(secondGroupId)
                send(process, "JOINER_NEW $joinerDevice")
                assertEquals(emptyList<String>(), expect(lines, "JOINER_READY"))
                send(process, "JOINER_KP")
                val joinerKeyPackage = expectFields(lines, "JOINER_KEY_PACKAGE", 1)[0]
                val joinerAddition = kotlinOwner.addRecipient(joinerKeyPackage)
                send(process, "JOINER_JOIN $secondGroupId ${joinerAddition.welcome} ${joinerAddition.ratchetTree}")
                assertEquals(emptyList<String>(), expect(lines, "JOINER_JOINED"))

                // Kotlin owner -> WASM joiner.
                val ownerPlaintext = "hello joiner from kotlin owner".toByteArray(Charsets.UTF_8)
                val ownerAad = aad("kotlin-owner-aad")
                val ownerCiphertext = kotlinOwner.createMessage(ownerAad, ownerPlaintext)
                assertFalse(ownerCiphertext.contains(hex(ownerPlaintext)), "ciphertext must not embed plaintext")
                send(process, "JOINER_RECV $ownerAad $ownerCiphertext")
                val joinerDecrypted = expectFields(lines, "JOINER_PLAINTEXT", 1)[0]
                assertContentEquals(ownerPlaintext, unhex(joinerDecrypted))

                // WASM joiner -> Kotlin owner.
                val joinerPlaintext = "hello kotlin from wasm joiner".toByteArray(Charsets.UTF_8)
                val joinerAad = aad("wasm-joiner-aad")
                send(process, "JOINER_SEND $joinerAad ${hex(joinerPlaintext)}")
                val joinerCiphertext = expectFields(lines, "JOINER_CIPHERTEXT", 1)[0]
                assertFalse(joinerCiphertext.contains(hex(joinerPlaintext)), "ciphertext must not embed plaintext")
                assertContentEquals(joinerPlaintext, kotlinOwner.decryptMessage(joinerAad, joinerCiphertext))
            } finally {
                kotlinOwner.destroy()
            }

            send(process, "QUIT")
            assertTrue(process.waitFor(10, TimeUnit.SECONDS), "node alice did not exit after QUIT")
            assertEquals(0, process.exitValue())
        } finally {
            bob?.destroy()
            runCatching { process.outputStream.close() }
            process.destroy()
            if (!process.waitFor(5, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(5, TimeUnit.SECONDS)
            }
        }
    }

    private fun send(process: Process, line: String) {
        process.outputStream.write((line + "\n").toByteArray(Charsets.UTF_8))
        process.outputStream.flush()
    }

    private fun nextLine(lines: LinkedBlockingQueue<String>): String {
        val line = lines.poll(LINE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        if (line == null) fail("timed out waiting for node alice after ${LINE_TIMEOUT_SECONDS}s")
        if (line == EOF) fail("node alice closed stdout unexpectedly")
        if (line.startsWith("ERROR")) fail("node alice reported failure: $line")
        return line
    }

    private fun expect(lines: LinkedBlockingQueue<String>, tag: String): List<String> {
        val line = nextLine(lines)
        val fields = line.split(" ")
        assertEquals(tag, fields[0], "unexpected response from node alice: $line")
        return fields.drop(1)
    }

    private fun expectFields(
        lines: LinkedBlockingQueue<String>,
        tag: String,
        count: Int,
    ): List<String> {
        val fields = expect(lines, tag)
        assertEquals(count, fields.size, "wrong field count for $tag")
        for (field in fields) {
            assertTrue(field.matches(Regex("[0-9a-f]+")), "non-hex field in $tag response")
        }
        return fields
    }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun unhex(value: String): ByteArray =
        ByteArray(value.length / 2) { value.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun aad(label: String): String = hex(label.toByteArray(Charsets.UTF_8))
}
