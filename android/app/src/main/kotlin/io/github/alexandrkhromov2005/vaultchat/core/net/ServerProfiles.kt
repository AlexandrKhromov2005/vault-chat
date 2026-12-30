package io.github.alexandrkhromov2005.vaultchat.core.net

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Non-secret saved HTTPS origins. Authentication and keys are not stored here. */
@Serializable
data class ServerProfile(val address: String, val label: String)

/** A bounded, canonical catalogue. An origin is its identity, not its display name. */
class ServerProfiles private constructor(
    val profiles: List<ServerProfile>,
    val selected: String?,
    private val allowLocalCleartext: Boolean,
) {
    fun saveAndSelect(input: String, label: String? = null): ServerProfiles {
        val address = ServerAddress.parse(input, allowLocalCleartext).toString()
        require(address.length <= MAX_ADDRESS_LENGTH) { "server address too long" }
        val existing = profiles.firstOrNull { it.address == address }
        val entry = ServerProfile(address, label?.let(::validLabel) ?: existing?.label ?: address)
        val updated = if (existing == null) {
            require(profiles.size < MAX_PROFILES) { "too many server profiles" }
            profiles + entry
        } else {
            profiles.map { if (it.address == address) entry else it }
        }
        return ServerProfiles(updated, address, allowLocalCleartext)
    }

    fun select(address: String): ServerProfiles {
        require(profiles.any { it.address == address }) { "unknown server profile" }
        return ServerProfiles(profiles, address, allowLocalCleartext)
    }

    fun rename(address: String, label: String): ServerProfiles {
        require(profiles.any { it.address == address }) { "unknown server profile" }
        return ServerProfiles(profiles.map { if (it.address == address) it.copy(label = validLabel(label)) else it },
            selected, allowLocalCleartext)
    }

    /** Removing an address from this list never deletes account data or keys. */
    fun remove(address: String): ServerProfiles {
        require(profiles.any { it.address == address }) { "unknown server profile" }
        val remaining = profiles.filterNot { it.address == address }
        return ServerProfiles(remaining, selected?.takeUnless { it == address }, allowLocalCleartext)
    }

    fun encode(): String = json.encodeToString(Document.serializer(), Document(1, profiles, selected))

    @Serializable
    private data class Document(val version: Int, val profiles: List<ServerProfile>, val selected: String?)

    companion object {
        const val MAX_PROFILES = 32
        private const val MAX_ADDRESS_LENGTH = 512
        private const val MAX_LABEL_LENGTH = 72
        private const val MAX_DOCUMENT_LENGTH = 65_536
        private val json = Json { ignoreUnknownKeys = false }

        private fun validLabel(input: String): String {
            val name = input.trim()
            require(name.isNotEmpty() && name.length <= MAX_LABEL_LENGTH && name.none { it.isISOControl() }) {
                "invalid server profile label"
            }
            return name
        }

        fun empty(allowLocalCleartext: Boolean) = ServerProfiles(emptyList(), null, allowLocalCleartext)

        /** Import the legacy address only on first migration. Do not silently overwrite malformed data. */
        fun restore(encoded: String?, legacy: String?, allowLocalCleartext: Boolean): ServerProfiles {
            if (encoded == null) {
                val result = empty(allowLocalCleartext)
                if (legacy.isNullOrBlank()) return result
                return runCatching { result.saveAndSelect(legacy) }.getOrElse { result }
            }
            require(encoded.length <= MAX_DOCUMENT_LENGTH) { "server profile document too large" }
            val doc = json.decodeFromString(Document.serializer(), encoded)
            require(doc.version == 1 && doc.profiles.size <= MAX_PROFILES) { "unsupported server profile document" }
            val addresses = mutableSetOf<String>()
            for (p in doc.profiles) {
                require(p.address.length <= MAX_ADDRESS_LENGTH &&
                    ServerAddress.parse(p.address, allowLocalCleartext).toString() == p.address &&
                    addresses.add(p.address)) { "invalid or duplicate server origin" }
                require(p.label == p.address || validLabel(p.label) == p.label) { "invalid server label" }
            }
            require(doc.selected == null || doc.selected in addresses) { "unknown selected server" }
            return ServerProfiles(doc.profiles.toList(), doc.selected, allowLocalCleartext)
        }
    }
}
