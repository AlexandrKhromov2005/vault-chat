package io.github.alexandrkhromov2005.vaultchat.core.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class ServerProfilesTest {
    @Test
    fun migratesLegacyAndRetainsIndependentOrigins() {
        val first = ServerProfiles.restore(null, "  CHAT.example.org/ ", false)
        assertEquals("https://chat.example.org", first.selected)
        val second = first.saveAndSelect("https://chat.example.org:8443", "Other")
        assertEquals(2, second.profiles.size)
        val back = second.select("https://chat.example.org")
        assertEquals("https://chat.example.org", back.selected)
        val roundtrip = ServerProfiles.restore(back.encode(), "ignored.example.org", false)
        assertEquals(back.selected, roundtrip.selected)
        assertEquals(back.profiles, roundtrip.profiles)
    }

    @Test
    fun canonicalDuplicatesDoNotCreateAnotherProfile() {
        val one = ServerProfiles.empty(false).saveAndSelect("example.org", "Work")
        val again = one.saveAndSelect("HTTPS://EXAMPLE.ORG:443/")
        assertEquals(listOf(ServerProfile("https://example.org", "Work")), again.profiles)
        val renamed = again.rename(again.selected!!, "Personal")
        assertEquals("Personal", renamed.profiles.single().label)
        assertNull(renamed.remove(renamed.selected!!).selected)
    }

    @Test
    fun rejectsCredentialsCleartextAndInvalidSelection() {
        val empty = ServerProfiles.empty(false)
        for (invalid in listOf("http://example.org", "https://user:pass@example.org", "https://example.org/path")) {
            assertThrows(IllegalArgumentException::class.java) { empty.saveAndSelect(invalid) }
        }
        assertThrows(IllegalArgumentException::class.java) { empty.select("https://unknown.example") }
        assertThrows(IllegalArgumentException::class.java) { empty.saveAndSelect("https://example.org", "bad\nlabel") }
        assertNull(ServerProfiles.restore(null, "http://example.org", false).selected)
    }

    @Test
    fun invalidPersistedCatalogueIsNotSilentlyOverwritten() {
        val json = """{"version":1,"profiles":[{"address":"http://example.org","label":"X"}],"selected":"http://example.org"}"""
        assertThrows(IllegalArgumentException::class.java) { ServerProfiles.restore(json, "valid.example.org", false) }
        val valid = ServerProfiles.empty(false).saveAndSelect("one.example.org").encode()
        assertThrows(IllegalArgumentException::class.java) { ServerProfiles.restore(valid.replace("\"version\":1", "\"version\":2"), null, false) }
    }
}
