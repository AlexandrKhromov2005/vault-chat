package io.github.alexandrkhromov2005.vaultchat.ui.auth

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import io.github.alexandrkhromov2005.vaultchat.AppContainer
import io.github.alexandrkhromov2005.vaultchat.BuildConfig
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import io.github.alexandrkhromov2005.vaultchat.ui.ScreenTransitions
import io.github.alexandrkhromov2005.vaultchat.ui.AccountSwitcher
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable

@Serializable
private object LoginRoute

@Serializable
private object RegisterRoute

/** Sign-in and registration, shown while nobody is signed in. */
@Composable
fun AuthFlow(container: AppContainer, reason: SessionState.Reason) {
    val model = viewModel {
        AuthViewModel(container.session, container.settings, container.allowLocalCleartext, BuildConfig.DEFAULT_SERVER)
    }
    val expected = remember { container.session.state.value }
    val retained by container.session.retainedAccounts.collectAsStateWithLifecycle()
    var showAccounts by remember { mutableStateOf(false) }
    var switching by remember { mutableStateOf(false) }
    var switchError by remember { mutableStateOf<Int?>(null) }
    val scope = rememberCoroutineScope()
    if (showAccounts) AccountSwitcher(retained.orEmpty(), null, switching, switchError,
        onSelect = { ref ->
            if (!switching && !model.busy) {
                switching = true
                scope.launch {
                    try {
                        if (container.session.switchAccount(ref, expected)) showAccounts = false
                        else switchError = R.string.switch_server_failed
                    } catch (e: CancellationException) { throw e }
                    catch (e: Exception) { switchError = R.string.switch_server_failed }
                    finally { switching = false }
                }
            }
        }, onAdd = null, onDismiss = { if (!switching) showAccounts = false })
    val navController = rememberNavController()
    ScreenTransitions.Host(navController, startDestination = LoginRoute) {
        composable<LoginRoute> {
            LoginScreen(
                model = model,
                sessionExpired = reason == SessionState.Reason.EXPIRED,
                onSavedAccounts = if (retained.orEmpty().isNotEmpty()) { { showAccounts = true; switchError = null } } else null,
                onRegister = {
                    model.dismissError()
                    navController.navigate(RegisterRoute)
                },
            )
        }
        composable<RegisterRoute> {
            // The account awaits confirmation: the sign-in screen says so.
            LaunchedEffect(model.createdEmail) {
                if (model.createdEmail != null) navController.popBackStack()
            }
            RegisterScreen(
                model = model,
                onBack = {
                    model.dismissError()
                    navController.popBackStack()
                },
            )
        }
    }
}
