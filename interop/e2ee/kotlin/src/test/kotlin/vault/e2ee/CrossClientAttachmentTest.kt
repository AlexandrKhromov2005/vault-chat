package vault.e2ee

import java.io.File
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.test.fail
import uniffi.vault_e2ee.openAttachment
import uniffi.vault_e2ee.sealAttachment

class CrossClientAttachmentTest {
    private val room = "11".repeat(16)
    private val group = "22".repeat(16)
    private val device = "33".repeat(16)
    private val content = "44".repeat(16)
    private val secondContent = "55".repeat(16)

    private companion object {
        const val EOF = "\u0000EOF"
        const val TIMEOUT_SECONDS = 30L
    }

    @Test
    fun wasmAndKotlinSealAndOpenInBothDirections() {
        val root = File(System.getProperty("vault.e2ee.vectors")).parentFile.parentFile
        val script = File(root, "cross_client_attachment.mjs")
        assertTrue(script.isFile)
        val process = ProcessBuilder("node", script.absolutePath)
            .directory(root)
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
            } finally {
                lines.put(EOF)
            }
        }
        reader.isDaemon = true
        reader.start()
        try {
            expect(lines, "READY", 0)
            val plaintext = "WASM seals, Kotlin opens".toByteArray(Charsets.UTF_8)
            send(process, listOf("SEAL", room, group, device, content, hex(plaintext)))
            val sealed = expect(lines, "SEALED", 2)
            val key = unhex(sealed[0])
            val ciphertext = unhex(sealed[1])
            assertContentEquals(plaintext, openAttachment(room, group, device, content, key, ciphertext))
            assertFailsWith<Exception> {
                openAttachment("66".repeat(16), group, device, content, key, ciphertext)
            }
            val kotlinTampered = ciphertext.copyOf()
            val last = kotlinTampered.size - 1
            kotlinTampered[last] = (kotlinTampered[last].toInt() xor 1).toByte()
            assertFailsWith<Exception> {
                openAttachment(room, group, device, content, key, kotlinTampered)
            }
            send(process, listOf("OPEN", room, group, device, secondContent, sealed[0], sealed[1]))
            expect(lines, "ERROR", 1)

            val reply = "Kotlin seals, WASM opens".toByteArray(Charsets.UTF_8)
            val kotlinSealed = sealAttachment(room, group, device, secondContent, reply)
            val openCommand = listOf(
                "OPEN", room, group, device, secondContent,
                hex(kotlinSealed.key), hex(kotlinSealed.ciphertext),
            )
            send(process, openCommand)
            val opened = expect(lines, "PLAINTEXT", 1)
            assertContentEquals(reply, unhex(opened[0]))
            val wrongDevice = openCommand.toMutableList()
            wrongDevice[3] = "77".repeat(16)
            send(process, wrongDevice)
            expect(lines, "ERROR", 1)
            val wasmTampered = kotlinSealed.ciphertext.copyOf()
            wasmTampered[13] = (wasmTampered[13].toInt() xor 1).toByte()
            val tamperedCommand = openCommand.toMutableList()
            tamperedCommand[6] = hex(wasmTampered)
            send(process, tamperedCommand)
            expect(lines, "ERROR", 1)

            send(process, listOf("QUIT"))
            assertTrue(process.waitFor(10, TimeUnit.SECONDS))
            assertEquals(0, process.exitValue())
        } finally {
            runCatching { process.outputStream.close() }
            process.destroy()
            if (!process.waitFor(5, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(5, TimeUnit.SECONDS)
            }
        }
    }

    private fun send(process: Process, fields: List<String>) {
        process.outputStream.write((fields.joinToString(" ") + "\n").toByteArray(Charsets.UTF_8))
        process.outputStream.flush()
    }

    private fun expect(lines: LinkedBlockingQueue<String>, tag: String, count: Int): List<String> {
        val line = lines.poll(TIMEOUT_SECONDS, TimeUnit.SECONDS) ?: fail("timed out waiting for Node")
        assertTrue(line != EOF, "Node closed stdout unexpectedly")
        val fields = line.split(" ")
        assertEquals(tag, fields[0])
        assertEquals(count, fields.size - 1)
        if (tag != "ERROR") {
            for (field in fields.drop(1)) {
                assertTrue(field.matches(Regex("[0-9a-f]+")))
            }
        }
        return fields.drop(1)
    }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun unhex(value: String): ByteArray =
        ByteArray(value.length / 2) { value.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
