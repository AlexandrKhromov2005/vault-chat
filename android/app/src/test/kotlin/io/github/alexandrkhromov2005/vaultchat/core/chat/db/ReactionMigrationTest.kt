package io.github.alexandrkhromov2005.vaultchat.core.chat.db

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.test.core.app.ApplicationProvider
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import java.io.File

@RunWith(SharedNativeRobolectricTestRunner::class)
class ReactionMigrationTest {
    @Test
    fun migrationKeepsStoredMessagesWithoutReactions() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val server = "https://chat.example.org"
        val user = "00000000-0000-4000-8000-0000000000aa"
        val name = ChatDatabases.fileName(server, user)
        val schema = JSONObject(File("schemas/${ChatDatabase::class.java.name}/9.json").readText()).getJSONObject("database")
        val legacy = SQLiteDatabase.openOrCreateDatabase(context.getDatabasePath(name), null)
        val entities = schema.getJSONArray("entities")
        for (index in 0 until entities.length()) {
            val entity = entities.getJSONObject(index)
            val table = entity.getString("tableName")
            legacy.execSQL(entity.getString("createSql").replace("`\${TABLE_NAME}`", "`$table`"))
            val indices = entity.optJSONArray("indices") ?: continue
            for (position in 0 until indices.length()) {
                legacy.execSQL(indices.getJSONObject(position).getString("createSql").replace("`\${TABLE_NAME}`", "`$table`"))
            }
        }
        legacy.execSQL("CREATE TABLE room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT)")
        legacy.execSQL("INSERT INTO room_master_table (id, identity_hash) VALUES (42, ?)", arrayOf(schema.getString("identityHash")))
        legacy.execSQL("INSERT INTO rooms (room_id, kind, is_private, created_at, activity) VALUES ('legacy-room', 'channel', 0, 0, 0)")
        legacy.execSQL(
            "INSERT INTO messages (room_id, sequence, message_id, sender_id, client_message_id, text, attachments, created_at) " +
                "VALUES ('legacy-room', 1, 'm-1', 's-1', 'c-1', 'kept', '', 1000)",
        )
        legacy.version = 9
        legacy.close()

        val database = ChatDatabases(context).open(server, user)
        database.openHelper.readableDatabase.query("SELECT text, reactions, reactions_version FROM messages WHERE message_id = 'm-1'").use {
            assertEquals(1, it.count)
            it.moveToFirst()
            assertEquals("kept", it.getString(0))
            assertEquals("", it.getString(1))
            assertEquals(0L, it.getLong(2))
        }
        database.close()
        context.deleteDatabase(name)
    }
}
