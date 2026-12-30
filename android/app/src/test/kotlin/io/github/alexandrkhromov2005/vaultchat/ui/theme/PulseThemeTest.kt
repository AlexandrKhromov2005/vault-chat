package io.github.alexandrkhromov2005.vaultchat.ui.theme

import android.content.ComponentName
import android.content.Context
import android.content.res.Configuration
import androidx.activity.ComponentActivity
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.font.FontFamily
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import io.github.alexandrkhromov2005.vaultchat.core.device.SharedNativeRobolectricTestRunner
import org.robolectric.Shadows.shadowOf

@RunWith(SharedNativeRobolectricTestRunner::class)
class PulseThemeTest {
    private val compose = createComposeRule()

    @get:Rule
    val rules: RuleChain = RuleChain.outerRule { base, _ ->
        object : Statement() {
            override fun evaluate() {
                val context = ApplicationProvider.getApplicationContext<Context>()
                shadowOf(context.packageManager).addActivityIfNotPresent(ComponentName(context, ComponentActivity::class.java))
                base.evaluate()
            }
        }
    }.around(compose)

    @Test
    fun systemLightAndDarkDrivePaletteAndReadableRootContent() {
        val dark = mutableStateOf(false)
        var background = Color.Unspecified
        var primary = Color.Unspecified
        var contentColor = Color.Unspecified
        var bodyFont: FontFamily? = null
        compose.setContent {
            val config = Configuration(LocalConfiguration.current).apply {
                uiMode = (uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or
                    (if (dark.value) Configuration.UI_MODE_NIGHT_YES else Configuration.UI_MODE_NIGHT_NO)
            }
            CompositionLocalProvider(LocalConfiguration provides config) {
                VaultChatTheme {
                    background = MaterialTheme.colorScheme.background
                    primary = MaterialTheme.colorScheme.primary
                    contentColor = LocalContentColor.current
                    bodyFont = MaterialTheme.typography.bodyLarge.fontFamily
                }
            }
        }
        compose.runOnIdle {
            assertEquals(Color(0xFFF3F6F5), background)
            assertEquals(Color(0xFF106246), primary)
            assertEquals(Color(0xFF1C2925), contentColor)
            assertEquals(Typography().bodyLarge.fontFamily, bodyFont)
            assertNotEquals(FontFamily.Monospace, bodyFont)
            dark.value = true
        }
        compose.runOnIdle {
            assertEquals(Color(0xFF181F22), background)
            assertEquals(Color(0xFF86E0B7), primary)
            assertEquals(Color(0xFFE8EFEB), contentColor)
            assertEquals(Typography().bodyLarge.fontFamily, bodyFont)
            assertNotEquals(FontFamily.Monospace, bodyFont)
        }
    }

    @Test
    fun themeColorsKeepTextAndSecurityStatusLegibleInBothModes() {
        fun contrast(a: Color, b: Color): Float {
            val x = a.luminance()
            val y = b.luminance()
            return (maxOf(x, y) + 0.05f) / (minOf(x, y) + 0.05f)
        }
        for (dark in listOf(false, true)) {
            val colors = vaultColors(dark)
            val surfaces = listOf(
                colors.background, colors.surface, colors.surfaceVariant, colors.surfaceContainer,
                colors.surfaceContainerHigh, colors.surfaceContainerHighest, colors.primaryContainer,
                colors.secondaryContainer,
            )
            val textColors = listOf(colors.onSurface, colors.onSurfaceVariant, colors.primary, colors.error)
            for (surface in surfaces) {
                for (foreground in textColors) {
                    assertTrue("dark=$dark foreground=$foreground surface=$surface", contrast(foreground, surface) >= 4.5f)
                }
                assertTrue("dark=$dark outline surface=$surface", contrast(colors.outline, surface) >= 3f)
            }
            val designated = listOf(
                colors.onBackground to colors.background, colors.onPrimary to colors.primary,
                colors.onSecondary to colors.secondary, colors.onSecondaryContainer to colors.secondaryContainer,
                colors.onPrimaryContainer to colors.primaryContainer, colors.onError to colors.error,
                colors.onErrorContainer to colors.errorContainer, colors.inverseOnSurface to colors.inverseSurface,
            )
            for ((foreground, surface) in designated) {
                assertTrue("dark=$dark designated on-color=$foreground surface=$surface", contrast(foreground, surface) >= 4.5f)
            }
        }
    }
}
