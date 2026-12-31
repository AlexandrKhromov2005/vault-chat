package io.github.alexandrkhromov2005.vaultchat.core.device

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.OpenOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Linux host synthetic-only transport. The trusted parent owns a fresh mode0700 root. */
internal class NativeRendezvousFiles(private val root: Path) {
    enum class PublicStage(val fileName: String, val maxBytes: Int) {
        PROPOSAL("proposal.json", 512), PROVISION("provision.json", 8192),
        OWNER_ARTIFACTS("owner.artifacts", 12 + 64 * 1024 + 64 * 1024 + 128 * 1024),
    }
    enum class SignalStage(val fileName: String) {
        READY("control.ready"), PUBLISHED("kp.published"), TAKE_READY("take.ready"), OWNER_PENDING("owner.pending"), PUBLISH_READY("publish.ready"), PUBLISH_DONE("publish.done"), READ_READY("read.ready"), DONE("control.done"), ACK_READY("ack.ready"), ACK_DONE("ack.done"),
    }
    private val dirMode = PosixFilePermissions.fromString("rwx------")
    private val fileMode = PosixFilePermissions.fromString("rw-------")
    private val perms = PosixFilePermissions.asFileAttribute(fileMode)
    private val ownerName = System.getProperty("user.name")
    private val rootKey: Any

    init {
        require(root.isAbsolute && root.normalize() == root)
        val attrs = Files.readAttributes(root, PosixFileAttributes::class.java, NOFOLLOW_LINKS)
        if (!attrs.isDirectory || attrs.permissions() != dirMode || attrs.owner().name != ownerName) reject()
        rootKey = attrs.fileKey() ?: reject()
    }

    private fun reject(): Nothing = throw IOException("synthetic native rendezvous unavailable")
    private fun checkRoot() {
        val attrs = Files.readAttributes(root, PosixFileAttributes::class.java, NOFOLLOW_LINKS)
        if (!attrs.isDirectory || attrs.permissions() != dirMode || attrs.owner().name != ownerName || attrs.fileKey() != rootKey) reject()
    }
    private fun syncRoot() { FileChannel.open(root, READ).use { it.force(true) } }
    private fun path(name: String) = root.resolve(name)

    fun writePublic(stage: PublicStage, body: ByteArray) = writeOnce(stage.fileName, body, stage.maxBytes)
    fun readPublic(stage: PublicStage): ByteArray = read(stage.fileName, stage.maxBytes)
    fun writeSignal(stage: SignalStage, body: ByteArray) = writeOnce(stage.fileName, body, 512)
    fun readSignal(stage: SignalStage): ByteArray = read(stage.fileName, 512)
    /** Parent-owned fixed stage, bounded wait is performed by the test only. */
    fun signalPresent(stage: SignalStage): Boolean {
        checkRoot()
        return Files.exists(path(stage.fileName), NOFOLLOW_LINKS)
    }
    fun writePrivate(body: ByteArray) {
        checkRoot()
        if (Files.exists(path(CLAIM), NOFOLLOW_LINKS)) reject()
        writeOnce(CONTROL, body, 8192)
    }

    /** Exclusive empty tombstone burns this run even if a later read fails. Never recreate/retry. */
    fun takePrivate(): ByteArray {
        checkRoot()
        FileChannel.open(path(CLAIM), setOf<OpenOption>(CREATE_NEW, WRITE, NOFOLLOW_LINKS), perms).use { it.force(true) }
        syncRoot()
        var value: ByteArray? = null
        try {
            val received = read(CONTROL, 8192)
            value = received
            Files.delete(path(CONTROL)) // fixed private file only; never follows symlink
            syncRoot()
            value = null
            return received
        } finally {
            value?.fill(0)
            // If read/delete failed, the durable claim still burns this run.
            // Best-effort remove only the fixed private file; parent cleans root.
            runCatching { Files.deleteIfExists(path(CONTROL)); syncRoot() }
        }
    }

    private fun writeOnce(name: String, body: ByteArray, maxBytes: Int) {
        if (body.size !in 1..maxBytes) reject()
        checkRoot()
        val tmp = path("$name.tmp-${UUID.randomUUID()}")
        var created = false
        try {
            FileChannel.open(tmp, setOf<OpenOption>(CREATE_NEW, WRITE, NOFOLLOW_LINKS), perms).use { channel ->
                created = true
                val buffer = ByteBuffer.wrap(body)
                while (buffer.hasRemaining()) if (channel.write(buffer) <= 0) reject()
                channel.force(true)
            }
            checkRoot()
            // Atomic create without replacement. Parent signals completion
            // only after temp unlink and directory sync; no partial reads.
            Files.createLink(path(name), tmp)
            Files.delete(tmp)
            created = false
            syncRoot()
        } finally {
            if (created) Files.deleteIfExists(tmp)
        }
    }

    private fun read(name: String, maxBytes: Int): ByteArray {
        checkRoot()
        val file = path(name)
        val before = Files.readAttributes(file, PosixFileAttributes::class.java, NOFOLLOW_LINKS)
        if (!before.isRegularFile || before.permissions() != fileMode || before.owner().name != ownerName ||
            before.fileKey() == null || before.size() !in 1..maxBytes.toLong() ||
            (Files.getAttribute(file, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() != 1L
        ) reject()
        val buffer = ByteBuffer.allocate(maxBytes + 1)
        try {
            FileChannel.open(file, setOf<OpenOption>(READ, NOFOLLOW_LINKS)).use { channel ->
                // No reads before rechecking the opened path, under the trusted
                // same-user parent. Hostile same-UID mutation/rollback is not claimed.
                val opened = Files.readAttributes(file, PosixFileAttributes::class.java, NOFOLLOW_LINKS)
                if (!opened.isRegularFile || opened.fileKey() != before.fileKey() || opened.permissions() != fileMode ||
                    opened.owner().name != ownerName || channel.size() != before.size()
                ) reject()
                while (buffer.hasRemaining()) {
                    val count = channel.read(buffer)
                    if (count < 0) break
                    if (count == 0) reject()
                }
                if (buffer.position().toLong() != before.size() || buffer.position() > maxBytes) reject()
            }
            checkRoot()
            return buffer.array().copyOf(buffer.position())
        } finally { buffer.array().fill(0) }
    }

    private companion object {
        const val CONTROL = "control.private"
        const val CLAIM = "control.claimed"
    }
}

class PairNativeRendezvousFilesTest {
    @get:Rule val folder = TemporaryFolder()
    private fun ownedRoot(): Path = folder.newFolder().toPath().toAbsolutePath().normalize().also {
        Files.setPosixFilePermissions(it, PosixFilePermissions.fromString("rwx------"))
    }

    @Test fun publicFilesAreImmutableAndPrivateControlBurnsOnFirstRead() {
        val root = ownedRoot()
        val r = NativeRendezvousFiles(root)
        val proposal = "synthetic proposal".encodeToByteArray()
        r.writePublic(NativeRendezvousFiles.PublicStage.PROPOSAL, proposal)
        assertArrayEquals(proposal, r.readPublic(NativeRendezvousFiles.PublicStage.PROPOSAL))
        assertTrue(runCatching { r.writePublic(NativeRendezvousFiles.PublicStage.PROPOSAL, byteArrayOf(1)) }.isFailure)
        assertTrue(runCatching { r.writePublic(NativeRendezvousFiles.PublicStage.PROVISION, ByteArray(8193)) }.isFailure)
        val artifactStage = NativeRendezvousFiles.PublicStage.OWNER_ARTIFACTS
        assertTrue(runCatching { r.writePublic(artifactStage, ByteArray(artifactStage.maxBytes + 1)) }.isFailure)
        r.writePublic(artifactStage, byteArrayOf(1, 2, 3))
        assertArrayEquals(byteArrayOf(1, 2, 3), r.readPublic(artifactStage))
        assertTrue(runCatching { r.writePublic(artifactStage, byteArrayOf(4)) }.isFailure)
        val pendingStage = NativeRendezvousFiles.SignalStage.OWNER_PENDING
        assertTrue(runCatching { r.writeSignal(pendingStage, ByteArray(513)) }.isFailure)
        r.writeSignal(pendingStage, ByteArray(512) { 1 })
        assertArrayEquals(ByteArray(512) { 1 }, r.readSignal(pendingStage))
        assertTrue(runCatching { r.writeSignal(pendingStage, byteArrayOf(2)) }.isFailure)
        val readStage = NativeRendezvousFiles.SignalStage.READ_READY
        assertTrue(runCatching { r.writeSignal(readStage, ByteArray(513)) }.isFailure)
        r.writeSignal(readStage, ByteArray(512) { 2 })
        assertArrayEquals(ByteArray(512) { 2 }, r.readSignal(readStage))
        assertTrue(runCatching { r.writeSignal(readStage, byteArrayOf(3)) }.isFailure)
        val privateBytes = "synthetic private only".encodeToByteArray()
        try {
            r.writePrivate(privateBytes)
            val received = r.takePrivate()
            try { assertTrue(received.contentEquals(privateBytes)) } finally { received.fill(0) }
            assertFalse(Files.exists(root.resolve("control.private"), NOFOLLOW_LINKS))
            assertTrue(Files.isRegularFile(root.resolve("control.claimed"), NOFOLLOW_LINKS))
            assertTrue(runCatching { r.takePrivate() }.isFailure)
            assertTrue(runCatching { r.writePrivate(privateBytes) }.isFailure)
        } finally { privateBytes.fill(0) }
    }

    @Test fun unsafeFilesAndDirectorySymlinksAreDenied() {
        val root = ownedRoot()
        val r = NativeRendezvousFiles(root)
        val other = ownedRoot()
        val target = Files.write(other.resolve("outside"), byteArrayOf(1))
        Files.createSymbolicLink(root.resolve("proposal.json"), target)
        assertTrue(runCatching { r.readPublic(NativeRendezvousFiles.PublicStage.PROPOSAL) }.isFailure)
        assertTrue(runCatching { r.writePublic(NativeRendezvousFiles.PublicStage.PROPOSAL, byteArrayOf(2)) }.isFailure)
        val wide = Files.write(root.resolve("provision.json"), byteArrayOf(3))
        Files.setPosixFilePermissions(wide, PosixFilePermissions.fromString("rw-r--r--"))
        assertTrue(runCatching { r.readPublic(NativeRendezvousFiles.PublicStage.PROVISION) }.isFailure)
        val alias = Files.createSymbolicLink(other.resolve("alias"), root)
        assertTrue(runCatching { NativeRendezvousFiles(alias) }.isFailure)
        Files.setPosixFilePermissions(other, PosixFilePermissions.fromString("rwxr-xr-x"))
        assertTrue(runCatching { NativeRendezvousFiles(other) }.isFailure)
        assertArrayEquals(byteArrayOf(1), Files.readAllBytes(target))
    }

    @Test fun missingPrivateControlBurnsRunBeforeAnyRetry() {
        val root = ownedRoot()
        val r = NativeRendezvousFiles(root)
        assertTrue(runCatching { r.takePrivate() }.isFailure)
        assertTrue(Files.isRegularFile(root.resolve("control.claimed"), NOFOLLOW_LINKS))
        assertTrue(runCatching { r.writePrivate("synthetic late private".encodeToByteArray()) }.isFailure)
        assertTrue(runCatching { r.takePrivate() }.isFailure)
    }

}
