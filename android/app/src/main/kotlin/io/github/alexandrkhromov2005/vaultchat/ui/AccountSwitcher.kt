package io.github.alexandrkhromov2005.vaultchat.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.session.ServerAccountReference

/** An account selector never sends credentials or opens a cross-origin request itself. */
@Composable
fun AccountSwitcher(
    accounts: Set<ServerAccountReference>,
    current: ServerAccountReference?,
    busy: Boolean,
    error: Int?,
    onSelect: (ServerAccountReference) -> Unit,
    onAdd: (() -> Unit)?,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(stringResource(R.string.switch_server_title)) },
        text = {
            Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) {
                accounts.sortedWith(compareBy({ it.server }, { it.userId })).forEach { ref ->
                    val sameOrigin = accounts.count { it.server == ref.server } > 1
                    TextButton(onClick = { onSelect(ref) }, enabled = !busy && ref != current,
                        modifier = Modifier.fillMaxWidth()) {
                        Text(if (sameOrigin) "${ref.server} (${ref.userId.takeLast(8)})" else ref.server)
                    }
                }
                error?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            if (onAdd != null) TextButton(onClick = onAdd, enabled = !busy) {
                Text(stringResource(R.string.add_another_account))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}
