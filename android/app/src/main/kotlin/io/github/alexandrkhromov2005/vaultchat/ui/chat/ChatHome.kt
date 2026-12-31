package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavBackStackEntry
import androidx.navigation.NavHostController
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.toRoute
import io.github.alexandrkhromov2005.vaultchat.AppContainer
import io.github.alexandrkhromov2005.vaultchat.Settings
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.SyncWorker
import io.github.alexandrkhromov2005.vaultchat.core.session.SessionState
import io.github.alexandrkhromov2005.vaultchat.core.session.ServerAccountReference
import io.github.alexandrkhromov2005.vaultchat.ui.AccountSwitcher
import io.github.alexandrkhromov2005.vaultchat.ui.ScreenTransitions
import io.github.alexandrkhromov2005.vaultchat.ui.device.DeviceIdentityScreen
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable

@Serializable
private data object RoomsRoute

@Serializable
private data class ConversationRoute(val roomId: String)

@Serializable
private data object NewChatRoute

@Serializable
private data object CreateChannelRoute

@Serializable
private data class MembersRoute(val roomId: String)

@Serializable
private data class AddMemberRoute(val roomId: String)

@Serializable
private data object DeviceIdentityRoute

/** The signed-in part of the app: the room list, conversations, new chats and members. */
@Composable
fun ChatHome(
    container: AppContainer,
    signedIn: SessionState.SignedIn,
    appLockEnabled: Boolean = false,
    toggleAppLock: () -> Unit = {},
) {
    val chat = remember(signedIn) { container.chats.get(signedIn) }
    var roomFilter by rememberRoomListFilter(signedIn)
    val retained by container.session.retainedAccounts.collectAsStateWithLifecycle()
    var showSwitcher by remember(signedIn) { mutableStateOf(false) }
    var switching by remember(signedIn) { mutableStateOf(false) }
    var switchError by remember(signedIn) { mutableStateOf<Int?>(null) }
    val switchScope = rememberCoroutineScope()
    fun changeAccount(target: ServerAccountReference?) {
        if (switching) return
        if (chat.calls.view.value?.state?.let { it != "ended" } == true) {
            switchError = R.string.switch_server_active_call
            return
        }
        switching = true
        switchError = null
        switchScope.launch {
            try {
                val changed = if (target == null) container.session.deactivateForAnotherAccount(signedIn)
                    else container.session.switchAccount(target, signedIn)
                if (!changed) switchError = R.string.switch_server_failed else showSwitcher = false
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                switchError = R.string.switch_server_failed
            } finally { switching = false }
        }
    }
    if (showSwitcher) AccountSwitcher(retained.orEmpty(), ServerAccountReference(signedIn.server.toString(), signedIn.userId),
        switching, switchError, onSelect = { changeAccount(it) }, onAdd = { changeAccount(null) },
        onDismiss = { if (!switching) showSwitcher = false })
    val navController = rememberNavController()
    // A room just opened or created replaces the screens that led to it.
    val openRoom = { roomId: String ->
        roomFilter = "" // A newly opened/created chat must be visible on return.
        navController.navigate(ConversationRoute(roomId)) {
            popUpTo<RoomsRoute>()
            launchSingleTop = true
        }
    }
    // A room from a tapped notification.
    val pendingRoom by container.openRoom.pending.collectAsStateWithLifecycle()
    LaunchedEffect(pendingRoom) {
        val roomId = container.openRoom.take(chat.databaseName) ?: return@LaunchedEffect
        navController.navigate(ConversationRoute(roomId)) {
            popUpTo<RoomsRoute>()
            launchSingleTop = true
        }
    }
    NotificationPermission(container.settings)
    // The fallback for lost pushes; it ends at once once nobody is signed in.
    val context = LocalContext.current
    LaunchedEffect(Unit) {
        SyncWorker.schedulePeriodic(context.applicationContext)
        container.updates.checkIfDue()
    }
    val update by container.updates.update.collectAsStateWithLifecycle()
    ScreenTransitions.Host(navController, startDestination = RoomsRoute) {
        composable<RoomsRoute> {
            RoomsScreen(
                chat = chat,
                username = signedIn.username,
                server = signedIn.server.toString(),
                logout = container.session::logout,
                appScope = container.appScope,
                openRoom = { roomId -> navController.navigate(ConversationRoute(roomId)) { launchSingleTop = true } },
                newChat = { navController.navigate(NewChatRoute) { launchSingleTop = true } },
                roomFilter = roomFilter,
                onRoomFilter = { roomFilter = it },
                openDeviceIdentity = { navController.navigate(DeviceIdentityRoute) { launchSingleTop = true } },
                update = update,
                appLockEnabled = appLockEnabled,
                toggleAppLock = toggleAppLock,
                switchServer = if (retained != null) { { showSwitcher = true; switchError = null } } else null,
            )
        }
        composable<DeviceIdentityRoute> { entry ->
            val operations = remember(signedIn) { container.deviceIdentity(signedIn) }
            DeviceIdentityScreen(
                session = signedIn,
                operations = operations,
                onBack = { navController.popOwn(entry) },
            )
        }
        composable<ConversationRoute> { entry ->
            val route = entry.toRoute<ConversationRoute>()
            ConversationScreen(
                chat,
                route.roomId,
                onBack = { navController.popOwn(entry) },
                onMembers = { navController.navigate(MembersRoute(route.roomId)) { launchSingleTop = true } },
            )
        }
        composable<NewChatRoute> { entry ->
            NewChatScreen(
                chat,
                onBack = { navController.popOwn(entry) },
                onOpened = openRoom,
                onCreateChannel = { navController.navigate(CreateChannelRoute) { launchSingleTop = true } },
            )
        }
        composable<CreateChannelRoute> { entry ->
            CreateChannelScreen(chat, onBack = { navController.popOwn(entry) }, onCreated = openRoom)
        }
        composable<MembersRoute> { entry ->
            val route = entry.toRoute<MembersRoute>()
            MembersScreen(
                chat,
                route.roomId,
                onBack = { navController.popOwn(entry) },
                // The room is gone, and with it the conversation below.
                onGone = { navController.popBackStack<RoomsRoute>(inclusive = false) },
                onAdd = { navController.navigate(AddMemberRoute(route.roomId)) { launchSingleTop = true } },
            )
        }
        composable<AddMemberRoute> { entry ->
            val route = entry.toRoute<AddMemberRoute>()
            AddMemberScreen(
                chat,
                route.roomId,
                onBack = { navController.popOwn(entry) },
                onGone = { navController.popBackStack<RoomsRoute>(inclusive = false) },
            )
        }
    }
}

/** Pops [entry] if it is on top, so that pressing back twice pops only it. */
private fun NavHostController.popOwn(entry: NavBackStackEntry) {
    if (currentBackStackEntry?.id == entry.id) popBackStack()
}

/** Asks once for the permission to show notifications (Android 13 and later). */
@Composable
private fun NotificationPermission(settings: Settings) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || settings.notificationsAsked) return
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    LaunchedEffect(Unit) {
        settings.notificationsAsked = true
        launcher.launch(Manifest.permission.POST_NOTIFICATIONS)
    }
}
