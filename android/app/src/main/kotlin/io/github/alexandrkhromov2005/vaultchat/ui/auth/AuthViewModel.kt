package io.github.alexandrkhromov2005.vaultchat.ui.auth

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.alexandrkhromov2005.vaultchat.Settings
import io.github.alexandrkhromov2005.vaultchat.core.net.ApiException
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerAddress
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerProfiles
import io.github.alexandrkhromov2005.vaultchat.core.net.ServerProfile
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** What went wrong with a sign-in or registration attempt. */
sealed interface AuthError {
    data class Server(val problem: ServerAddress.Problem) : AuthError

    data class Api(val error: ApiException) : AuthError

    /** The account was created, but signing in to it failed. */
    data class Registered(val error: ApiException) : AuthError
}

/** What happened to an attempt that did not sign in, when it is not an error. */
enum class AuthNotice {
    /** The account was created; the email has to be confirmed before login. */
    CONFIRM_EMAIL,

    /** Another confirmation email was asked for. */
    CONFIRMATION_REQUESTED,
}

/**
 * State shared by the sign-in and registration screens. A successful attempt
 * changes the session state, which replaces these screens.
 */
class AuthViewModel(
    private val session: SessionManager,
    private val settings: Settings,
    private val allowLocalCleartext: Boolean,
    defaultServer: String,
) : ViewModel() {

    private var catalogue by mutableStateOf(runCatching {
        ServerProfiles.restore(settings.serverProfilesJson, settings.lastServer, allowLocalCleartext)
    }.getOrNull())
    val savedServers: List<ServerProfile> get() = catalogue?.profiles.orEmpty()
    val savedServersUnavailable: Boolean get() = catalogue == null
    var server by mutableStateOf(catalogue?.selected ?: settings.lastServer ?: defaultServer)
        private set
    var profileOperationFailed by mutableStateOf(false)
        private set
    var serverEpoch by mutableStateOf(0)
        private set

    /** Switching the target invalidates form state, not just the hostname. */
    fun editServer(value: String) {
        if (busy || value == server) return
        server = value
        serverEpoch += 1
        createdEmail = null
        profileOperationFailed = false
        dismissError()
    }

    fun selectServer(profile: ServerProfile) {
        if (busy) return
        val next = catalogue?.select(profile.address) ?: return
        editServer(profile.address)
        persistCatalogue(next)
    }

    /** Save an address without making a network request or asking for credentials. */
    fun saveCurrentServer() {
        if (busy) return
        val current = catalogue ?: return
        val next = try {
            current.saveAndSelect(server)
        } catch (e: ServerAddress.InvalidException) {
            error = AuthError.Server(e.problem)
            return
        } catch (e: IllegalArgumentException) {
            profileOperationFailed = true
            return
        }
        // Normalisation of what the user typed does not change the origin.
        server = next.selected!!
        persistCatalogue(next)
    }

    /** Removes the saved address only; no session, account or local data is deleted. */
    fun removeCurrentServer() {
        if (busy) return
        val current = catalogue ?: return
        if (current.profiles.none { it.address == server }) return
        val next = current.remove(server)
        editServer("")
        persistCatalogue(next)
    }

    fun renameCurrentServer(label: String) {
        if (busy) return
        val current = catalogue ?: return
        if (current.profiles.none { it.address == server }) return
        val next = try {
            current.rename(server, label)
        } catch (e: IllegalArgumentException) {
            profileOperationFailed = true
            return
        }
        persistCatalogue(next)
    }

    val currentServerProfile: ServerProfile? get() = savedServers.firstOrNull { it.address == server }
    val currentServerSaved: Boolean get() = currentServerProfile != null

    private fun persistCatalogue(next: ServerProfiles) {
        catalogue = next
        settings.serverProfilesJson = next.encode()
        settings.lastServer = next.selected
        profileOperationFailed = false
    }

    var busy by mutableStateOf(false)
        private set

    var error by mutableStateOf<AuthError?>(null)
        private set

    var notice by mutableStateOf<AuthNotice?>(null)
        private set

    /** The email of an account created to be confirmed, for the sign-in screen to take over. */
    var createdEmail by mutableStateOf<String?>(null)

    fun login(email: String, password: String) = submit { address ->
        session.login(address, email.trim(), password)
    }

    fun register(email: String, username: String, password: String, invitationToken: String) = submit { address ->
        if (session.register(address, email.trim(), username.trim(), password, invitationToken.trim())) {
            // Login is refused until the link in the email is opened.
            createdEmail = email.trim()
            notice = AuthNotice.CONFIRM_EMAIL
            return@submit
        }
        // A repeated registration would be rejected, so a failure from here on
        // is reported as such.
        try {
            session.login(address, email.trim(), password)
        } catch (e: ApiException) {
            throw RegisteredException(e)
        }
    }

    fun requestConfirmation(email: String, password: String) = submit { address ->
        session.requestEmailVerification(address, email.trim(), password)
        notice = AuthNotice.CONFIRMATION_REQUESTED
    }

    fun dismissError() {
        error = null
        notice = null
    }

    private fun submit(attempt: suspend (ServerAddress) -> Unit) {
        if (busy) return
        val address = try {
            ServerAddress.parse(server, allowLocalCleartext)
        } catch (e: ServerAddress.InvalidException) {
            error = AuthError.Server(e.problem)
            return
        }
        server = address.toString()
        settings.lastServer = server
        // A corrupt catalogue remains intact rather than being overwritten;
        // manual sign-in still works. A valid address is saved without credentials.
        catalogue?.let { current ->
            runCatching { current.saveAndSelect(server) }.getOrNull()?.let { next ->
                persistCatalogue(next)
            }
        }
        busy = true
        error = null
        notice = null
        viewModelScope.launch {
            try {
                attempt(address)
            } catch (e: RegisteredException) {
                error = AuthError.Registered(e.error)
            } catch (e: ApiException) {
                error = AuthError.Api(e)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A defect must not crash the app on the sign-in screen.
                error = AuthError.Api(ApiException(0, "unexpected", e.javaClass.name, cause = e))
            } finally {
                busy = false
            }
        }
    }
}

private class RegisteredException(val error: ApiException) : Exception(error)
