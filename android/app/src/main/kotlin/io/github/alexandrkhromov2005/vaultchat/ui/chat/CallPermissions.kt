package io.github.alexandrkhromov2005.vaultchat.ui.chat

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat
import io.github.alexandrkhromov2005.vaultchat.core.calls.CallRole
import io.github.alexandrkhromov2005.vaultchat.core.calls.CallView

// ACCESS_LOCAL_NETWORK exists since API 36 (Local Network Protection). Without
// it the system rejects the app's traffic to private addresses, so LAN ICE
// candidates fail. The call still works through a public TURN relay, so only
// the microphone is mandatory.
internal fun callPermissions(sdkInt: Int): List<String> =
    if (sdkInt >= 36) {
        listOf(Manifest.permission.RECORD_AUDIO, Manifest.permission.ACCESS_LOCAL_NETWORK)
    } else {
        listOf(Manifest.permission.RECORD_AUDIO)
    }

internal fun missingCallPermissions(sdkInt: Int, isGranted: (String) -> Boolean): List<String> =
    callPermissions(sdkInt).filterNot(isGranted)

internal fun missingCallPermissions(context: Context): List<String> =
    missingCallPermissions(Build.VERSION.SDK_INT) { permission ->
        ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED
    }

// The microphone is required; a denied local network permission only degrades
// LAN connectivity, so the call may proceed.
internal fun canProceedWithCall(results: Map<String, Boolean>): Boolean =
    results[Manifest.permission.RECORD_AUDIO] != false

// Only route the result of a permission prompt to its original target.
internal fun matchesOutgoingPermission(requestedRoom: String, currentRoom: String): Boolean = requestedRoom == currentRoom

internal fun matchesIncomingPermission(requestedRoom: String, requestedCall: String, current: CallView?): Boolean =
    current != null && current.roomId == requestedRoom && current.callId == requestedCall &&
        current.state == "ringing" && current.role == CallRole.CALLEE

/** Opens only this app's permission settings, in response to an explicit user
 * action. Returning from Settings never starts or accepts a call. */
internal fun callPermissionSettingsIntent(context: Context): Intent = Intent(
    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
    Uri.fromParts("package", context.packageName, null),
).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

internal fun openCallPermissionSettings(context: Context): Boolean = try {
    context.startActivity(callPermissionSettingsIntent(context))
    true
} catch (_: ActivityNotFoundException) {
    false
} catch (_: SecurityException) {
    false
}
