package io.github.alexandrkhromov2005.vaultchat.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color

// Keep the app and web client in the same quiet, neutral / emerald family.
private val VaultLight = lightColorScheme(
    primary = Color(0xFF106246),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE2EFE8),
    onPrimaryContainer = Color(0xFF106246),
    secondary = Color(0xFF4C6057),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE3EEE8),
    onSecondaryContainer = Color(0xFF1C2925),
    tertiary = Color(0xFF4C6057),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFE3EEE8),
    onTertiaryContainer = Color(0xFF1C2925),
    background = Color(0xFFF3F6F5),
    onBackground = Color(0xFF1C2925),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1C2925),
    surfaceVariant = Color(0xFFE3EEE8),
    onSurfaceVariant = Color(0xFF4C6057),
    surfaceTint = Color(0xFF106246),
    surfaceDim = Color(0xFFE3EEE8),
    surfaceBright = Color(0xFFFFFFFF),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF3F6F5),
    surfaceContainer = Color(0xFFEAF0ED),
    surfaceContainerHigh = Color(0xFFE3EEE8),
    surfaceContainerHighest = Color(0xFFE3EEE8),
    outline = Color(0xFF788B82),
    outlineVariant = Color(0xFF788B82),
    inverseSurface = Color(0xFF222C2D),
    inverseOnSurface = Color(0xFFE8EFEB),
    inversePrimary = Color(0xFF86E0B7),
    error = Color(0xFFA32132),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFCE6E8),
    onErrorContainer = Color(0xFFA32132),
)

private val VaultDark = darkColorScheme(
    primary = Color(0xFF86E0B7),
    onPrimary = Color(0xFF122E24),
    primaryContainer = Color(0xFF263C33),
    onPrimaryContainer = Color(0xFF86E0B7),
    secondary = Color(0xFFB0C1B9),
    onSecondary = Color(0xFF181F22),
    secondaryContainer = Color(0xFF293C36),
    onSecondaryContainer = Color(0xFFE8EFEB),
    tertiary = Color(0xFFB0C1B9),
    onTertiary = Color(0xFF181F22),
    tertiaryContainer = Color(0xFF293C36),
    onTertiaryContainer = Color(0xFFE8EFEB),
    background = Color(0xFF181F22),
    onBackground = Color(0xFFE8EFEB),
    surface = Color(0xFF222C2D),
    onSurface = Color(0xFFE8EFEB),
    surfaceVariant = Color(0xFF293C36),
    onSurfaceVariant = Color(0xFFB0C1B9),
    surfaceTint = Color(0xFF86E0B7),
    surfaceDim = Color(0xFF181F22),
    surfaceBright = Color(0xFF293C36),
    surfaceContainerLowest = Color(0xFF181F22),
    surfaceContainerLow = Color(0xFF222C2D),
    surfaceContainer = Color(0xFF222C2D),
    surfaceContainerHigh = Color(0xFF293C36),
    surfaceContainerHighest = Color(0xFF293C36),
    outline = Color(0xFF83948D),
    outlineVariant = Color(0xFF83948D),
    inverseSurface = Color(0xFFF3F6F5),
    inverseOnSurface = Color(0xFF1C2925),
    inversePrimary = Color(0xFF106246),
    error = Color(0xFFFFB0B6),
    onError = Color(0xFF181F22),
    errorContainer = Color(0xFF492B30),
    onErrorContainer = Color(0xFFFFB0B6),
)

internal fun vaultColors(darkTheme: Boolean) = if (darkTheme) VaultDark else VaultLight

@Composable
fun VaultChatTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = vaultColors(darkTheme),
        typography = Typography(),
    ) {
        // Every root, including the app-lock-only screen, has an opaque,
        // matching surface and readable content color before its own layout.
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background,
            contentColor = MaterialTheme.colorScheme.onBackground,
            content = content,
        )
    }
}
