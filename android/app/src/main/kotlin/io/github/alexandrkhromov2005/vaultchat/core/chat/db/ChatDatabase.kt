package io.github.alexandrkhromov2005.vaultchat.core.chat.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import io.github.alexandrkhromov2005.vaultchat.core.chat.SessionFiles
import java.io.File
import java.security.MessageDigest

/**
 * The chat data of one user on one server. Each pair has its own file, so
 * that nothing of one account is ever shown to another; files of other
 * sessions are deleted by [ChatDatabases.deleteAllExcept].
 */
@Database(
    entities = [
        RoomEntity::class, TimelineEntity::class, MessageEntity::class, ProfileEntity::class, OutgoingEntity::class,
        MemberEntity::class, RosterEntity::class, FileEntity::class, OutgoingFileEntity::class,
        NotifiedEntity::class, RoomsListedEntity::class,
    ],
    // 2: times in microseconds instead of milliseconds.
    // 3: the outgoing queue.
    // 4: the newest sequence when an outgoing row was queued.
    // 5: rosters of rooms.
    // 6: metadata of files, files of queued messages.
    // 7: what notifications have shown.
    // 8: whether a complete room list has been stored.
    // 9: immutable room encryption mode, with plain as the legacy default.
    // 10: reactions of messages.
    // 11: revisions, edits and tombstones of messages.
    // 12: thread metadata of messages.
    version = 12,
)
abstract class ChatDatabase : RoomDatabase() {
    abstract fun dao(): ChatDao
}

internal val MIGRATION_8_9 = object : Migration(8, 9) {
    override fun migrate(db: SupportSQLiteDatabase) {
        db.execSQL("ALTER TABLE rooms ADD COLUMN encryption_mode TEXT NOT NULL DEFAULT 'plain'")
    }
}

/** Stored messages have no reactions until a page, an answer or an event brings them. */
internal val MIGRATION_9_10 = object : Migration(9, 10) {
    override fun migrate(db: SupportSQLiteDatabase) {
        db.execSQL("ALTER TABLE messages ADD COLUMN reactions TEXT NOT NULL DEFAULT ''")
        db.execSQL("ALTER TABLE messages ADD COLUMN reactions_version INTEGER NOT NULL DEFAULT 0")
    }
}

// Stored messages are unchanged: revision 0, never edited, not deleted.
internal val MIGRATION_10_11 = object : Migration(10, 11) {
    override fun migrate(db: SupportSQLiteDatabase) {
        db.execSQL("ALTER TABLE messages ADD COLUMN revision INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE messages ADD COLUMN edited_at INTEGER")
        db.execSQL("ALTER TABLE messages ADD COLUMN deleted_at INTEGER")
    }
}

/**
 * Stored messages predate threads: their existing edits and deletions stay as
 * they are and they gain no root, replies or reply aggregate. No row is
 * rewritten or removed, and only message columns and indices are added.
 */
internal val MIGRATION_11_12 = object : Migration(11, 12) {
    override fun migrate(db: SupportSQLiteDatabase) {
        db.execSQL("ALTER TABLE messages ADD COLUMN thread_root_id TEXT")
        db.execSQL("ALTER TABLE messages ADD COLUMN reply_count INTEGER NOT NULL DEFAULT 0")
        db.execSQL("ALTER TABLE messages ADD COLUMN last_reply_sequence INTEGER")
        db.execSQL("ALTER TABLE messages ADD COLUMN last_reply_at INTEGER")
        db.execSQL(
            "CREATE INDEX IF NOT EXISTS `index_messages_room_id_message_id` " +
                "ON `messages` (`room_id`, `message_id`)",
        )
        db.execSQL(
            "CREATE INDEX IF NOT EXISTS `index_messages_room_id_thread_root_id_sequence` " +
                "ON `messages` (`room_id`, `thread_root_id`, `sequence`)",
        )
    }
}

/** Database files of the app's sessions. */
open class ChatDatabases(private val context: Context) {

    fun open(server: String, userId: String): ChatDatabase =
        Room.databaseBuilder(context, ChatDatabase::class.java, fileName(server, userId))
            .addMigrations(MIGRATION_8_9, MIGRATION_9_10, MIGRATION_10_11, MIGRATION_11_12)
            // There is no released schema yet; from the first release on,
            // every version change needs a migration and a test.
            .fallbackToDestructiveMigration(dropAllTables = true)
            .build()

    /** The private directories of the session whose database is [databaseName]. */
    fun files(databaseName: String): SessionFiles {
        val name = databaseName.removeSuffix(SUFFIX)
        return SessionFiles(cache = File(cacheRoot, name), staging = File(stagingRoot, name))
    }

    /** Deletes the database files and directories of every session except those named in [keep]. */
    open fun deleteAllExcept(keep: Set<String>) {
        context.databaseList()
            .filter { it.startsWith(PREFIX) && it.endsWith(SUFFIX) && it !in keep }
            .forEach { context.deleteDatabase(it) }
        val kept = keep.map { it.removeSuffix(SUFFIX) }.toSet()
        for (root in listOf(cacheRoot, stagingRoot)) {
            root.listFiles().orEmpty().filter { it.name !in kept }.forEach { it.deleteRecursively() }
        }
    }

    // Under noBackupFilesDir, staged copies never enter a backup.
    private val cacheRoot get() = File(context.cacheDir, "attachments")
    private val stagingRoot get() = File(context.noBackupFilesDir, "outbox")

    companion object {
        private const val PREFIX = "chat-"
        private const val SUFFIX = ".db"

        /** The file name hides the server and user behind a hash. */
        fun fileName(server: String, userId: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest("$server\n$userId".toByteArray())
            return PREFIX + digest.take(16).joinToString("") { "%02x".format(it) } + SUFFIX
        }
    }
}
