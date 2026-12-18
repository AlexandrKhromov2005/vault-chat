package io.github.alexandrkhromov2005.vaultchat.ui.chat

import androidx.annotation.StringRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.unit.dp
import io.github.alexandrkhromov2005.vaultchat.R
import io.github.alexandrkhromov2005.vaultchat.core.chat.Reaction
import io.github.alexandrkhromov2005.vaultchat.core.chat.Reactions

/** How a reaction of ADR 0015 is shown and named. */
private class ReactionStyle(val glyph: String, @StringRes val label: Int)

private val STYLES = mapOf(
    "thumbs_up" to ReactionStyle("\uD83D\uDC4D", R.string.reaction_thumbs_up),
    "thumbs_down" to ReactionStyle("\uD83D\uDC4E", R.string.reaction_thumbs_down),
    "heart" to ReactionStyle("\u2764\uFE0F", R.string.reaction_heart),
    "laugh" to ReactionStyle("\uD83D\uDE02", R.string.reaction_laugh),
    "surprised" to ReactionStyle("\uD83D\uDE2E", R.string.reaction_surprised),
    "sad" to ReactionStyle("\uD83D\uDE22", R.string.reaction_sad),
    "fire" to ReactionStyle("\uD83D\uDD25", R.string.reaction_fire),
    "party" to ReactionStyle("\uD83C\uDF89", R.string.reaction_party),
)

/**
 * Calls [onLongPress] when the element is held without moving, wherever in it,
 * also on a file tile, which takes ordinary taps for itself: the press is
 * seen before the children see it. Once it fires, the rest of the press is
 * consumed, so lifting the finger does not tap what lies under it.
 */
internal fun Modifier.longPressBeforeChildren(onLongPress: () -> Unit): Modifier = pointerInput(Unit) {
    awaitEachGesture {
        val down = awaitFirstDown(requireUnconsumed = false, pass = PointerEventPass.Initial)
        val ended = withTimeoutOrNull(viewConfiguration.longPressTimeoutMillis) {
            while (true) {
                val change = awaitPointerEvent(PointerEventPass.Initial).changes.firstOrNull { it.id == down.id }
                if (change == null || !change.pressed || change.isConsumed) break
                if ((change.position - down.position).getDistance() > viewConfiguration.touchSlop) break
            }
        }
        // Lifted, moved (a scroll) or taken by another gesture first.
        if (ended != null) return@awaitEachGesture
        onLongPress()
        do {
            val event = awaitPointerEvent(PointerEventPass.Initial)
            event.changes.forEach { it.consume() }
        } while (event.changes.any { it.pressed })
    }
}

/**
 * The reactions under a message. A tap puts or removes the user's own,
 * when [onToggle] is given; the user's own are marked.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ReactionChips(reactions: List<Reaction>, onToggle: ((key: String, reacted: Boolean) -> Unit)?, modifier: Modifier = Modifier) {
    if (reactions.isEmpty()) return
    FlowRow(
        modifier.padding(top = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        for (reaction in reactions) {
            val style = STYLES[reaction.key] ?: continue
            val description = stringResource(R.string.reaction_count, stringResource(style.label), reaction.count)
            val shape = RoundedCornerShape(12.dp)
            val colors = MaterialTheme.colorScheme
            val action = if (onToggle != null) {
                Modifier.toggleable(value = reaction.mine) { onToggle(reaction.key, it) }
            } else {
                Modifier.semantics { toggleableState = ToggleableState(reaction.mine) }
            }
            Row(
                Modifier
                    .clip(shape)
                    .background(if (reaction.mine) colors.secondaryContainer else colors.surfaceContainerHigh)
                    .then(if (reaction.mine) Modifier.border(BorderStroke(1.dp, colors.primary), shape) else Modifier)
                    .then(action)
                    .semantics { contentDescription = description }
                    .padding(horizontal = 8.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "${style.glyph} ${reaction.count}",
                    style = MaterialTheme.typography.labelLarge,
                    color = if (reaction.mine) colors.onSecondaryContainer else colors.onSurfaceVariant,
                    modifier = Modifier.clearAndSetSemantics { },
                )
            }
        }
    }
}

/**
 * The whole set of reactions to choose from, anchored to a message. Choosing
 * one of the user's own removes it.
 */
@Composable
internal fun ReactionPicker(
    expanded: Boolean,
    reactions: List<Reaction>,
    onDismiss: () -> Unit,
    onToggle: (key: String, reacted: Boolean) -> Unit,
) {
    DropdownMenu(expanded = expanded, onDismissRequest = onDismiss) {
        val mine = reactions.filter { it.mine }.mapTo(mutableSetOf()) { it.key }
        Row(Modifier.padding(horizontal = 8.dp), horizontalArrangement = Arrangement.spacedBy(2.dp)) {
            for (key in Reactions.KEYS) {
                val style = STYLES.getValue(key)
                val label = stringResource(style.label)
                val chosen = key in mine
                Box(
                    Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .then(if (chosen) Modifier.background(MaterialTheme.colorScheme.secondaryContainer) else Modifier)
                        .toggleable(value = chosen) {
                            onDismiss()
                            onToggle(key, it)
                        }
                        .semantics { contentDescription = label },
                    contentAlignment = Alignment.Center,
                ) {
                    Text(style.glyph, style = MaterialTheme.typography.titleLarge, modifier = Modifier.clearAndSetSemantics { })
                }
            }
        }
    }
}
