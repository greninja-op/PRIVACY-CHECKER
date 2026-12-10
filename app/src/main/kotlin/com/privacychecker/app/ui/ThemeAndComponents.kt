package com.privacychecker.app.ui

import android.content.Context
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.PauseCircle
import androidx.compose.material.icons.filled.RemoveRedEye
import androidx.compose.material.icons.filled.WarningAmber
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import com.privacychecker.core.model.EvidenceSource
import com.privacychecker.core.model.VpnEnforcementState

enum class MotionMode(val displayLabel: String) {
    SYSTEM("System"),
    REDUCED("Reduced"),
    FULL("Full")
}

data class PrivacyMotionSpecs(
    val reduced: Boolean,
    val fastEffect: FiniteAnimationSpec<Float>,
    val standardContainer: FiniteAnimationSpec<IntSize>,
    val expressiveSpatial: FiniteAnimationSpec<Float>
)

val LocalMotionSpecs = staticCompositionLocalOf {
    PrivacyMotionSpecs(
        reduced = false,
        fastEffect = spring(dampingRatio = 0.92f, stiffness = 900f),
        standardContainer = spring(dampingRatio = 0.90f, stiffness = 750f),
        expressiveSpatial = spring(dampingRatio = 0.88f, stiffness = 650f)
    )
}

fun resolveMotionSpecs(context: Context, mode: MotionMode): PrivacyMotionSpecs {
    val animatorScale = runCatching {
        Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
    }.getOrDefault(1f)
    val powerSave = runCatching {
        (context.getSystemService(Context.POWER_SERVICE) as? PowerManager)?.isPowerSaveMode == true
    }.getOrDefault(false)

    val useReduced = mode == MotionMode.REDUCED ||
        animatorScale <= 0f ||
        (mode == MotionMode.SYSTEM && powerSave)

    return if (useReduced) {
        PrivacyMotionSpecs(
            reduced = true,
            fastEffect = snap(),
            standardContainer = snap(),
            expressiveSpatial = snap()
        )
    } else if (mode == MotionMode.FULL) {
        PrivacyMotionSpecs(
            reduced = false,
            fastEffect = spring(dampingRatio = 0.90f, stiffness = 850f),
            standardContainer = spring(dampingRatio = 0.88f, stiffness = 700f),
            expressiveSpatial = spring(dampingRatio = 0.86f, stiffness = 600f)
        )
    } else {
        // Apple-style interactive spring: crisp, near-critically damped, zero sluggishness.
        PrivacyMotionSpecs(
            reduced = false,
            fastEffect = spring(dampingRatio = 0.92f, stiffness = 900f),
            standardContainer = spring(dampingRatio = 0.90f, stiffness = 750f),
            expressiveSpatial = spring(dampingRatio = 0.88f, stiffness = 650f)
        )
    }
}

private val ExpressiveLightColors = lightColorScheme(
    primary = Color(0xFF4B47B8),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE2E0FF),
    onPrimaryContainer = Color(0xFF0E096A),
    secondary = Color(0xFF1B6D4E),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFA7F3D0),
    onSecondaryContainer = Color(0xFF002114),
    tertiary = Color(0xFF92400E),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFEF3C7),
    onTertiaryContainer = Color(0xFF2D1600)
)

private val ExpressiveDarkColors = darkColorScheme(
    primary = Color(0xFFC3C0FF),
    onPrimary = Color(0xFF1C1686),
    primaryContainer = Color(0xFF332E9E),
    onPrimaryContainer = Color(0xFFE2E0FF),
    secondary = Color(0xFF8CD6B4),
    onSecondary = Color(0xFF003824),
    secondaryContainer = Color(0xFF005136),
    onSecondaryContainer = Color(0xFFA7F3D0),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF451A03),
    tertiaryContainer = Color(0xFF6B3100),
    onTertiaryContainer = Color(0xFFFEF3C7)
)

private val ExpressiveShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

@Composable
fun PrivacyCheckerTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    motionMode: MotionMode = MotionMode.SYSTEM,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> ExpressiveDarkColors
        else -> ExpressiveLightColors
    }
    val motionSpecs = resolveMotionSpecs(context, motionMode)

    CompositionLocalProvider(LocalMotionSpecs provides motionSpecs) {
        MaterialTheme(
            colorScheme = colorScheme,
            shapes = ExpressiveShapes,
            content = content
        )
    }
}

@Composable
fun EvidenceBadge(source: EvidenceSource, modifier: Modifier = Modifier) {
    val (bg, fg) = when (source) {
        EvidenceSource.OS_REPORTED -> MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
        EvidenceSource.CODE_MATCH -> MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
        EvidenceSource.OBSERVED_CONNECTION -> MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
        EvidenceSource.DEVELOPER_DISCLOSURE -> MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
        EvidenceSource.INFERRED -> MaterialTheme.colorScheme.surfaceContainerHigh to MaterialTheme.colorScheme.onSurface
        EvidenceSource.UNKNOWN -> MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
    }
    Surface(
        color = bg,
        contentColor = fg,
        shape = MaterialTheme.shapes.small,
        modifier = modifier
    ) {
        Text(
            text = source.displayLabel,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

@Composable
fun VpnStatusBanner(
    vpnState: VpnEnforcementState,
    vpnDetail: String,
    networkTransport: String,
    firestackBundled: Boolean
) {
    val (containerColor, contentColor, icon) = when (vpnState) {
        VpnEnforcementState.ACTIVE_ENFORCEMENT -> Triple(
            MaterialTheme.colorScheme.secondaryContainer,
            MaterialTheme.colorScheme.onSecondaryContainer,
            Icons.Default.CheckCircle
        )
        VpnEnforcementState.MONITORING -> Triple(
            MaterialTheme.colorScheme.primaryContainer,
            MaterialTheme.colorScheme.onPrimaryContainer,
            Icons.Default.RemoveRedEye
        )
        VpnEnforcementState.DEGRADED_COVERAGE -> Triple(
            MaterialTheme.colorScheme.tertiaryContainer,
            MaterialTheme.colorScheme.onTertiaryContainer,
            Icons.Default.WarningAmber
        )
        VpnEnforcementState.PAUSED -> Triple(
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.onSurfaceVariant,
            Icons.Default.PauseCircle
        )
        VpnEnforcementState.STOPPED -> Triple(
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
            Icons.Default.ErrorOutline
        )
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = containerColor, contentColor = contentColor),
        shape = MaterialTheme.shapes.large,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(icon, contentDescription = vpnState.displayLabel)
                Text(
                    text = "Firewall State: ${vpnState.displayLabel}",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
            }
            Text(
                text = "Network: $networkTransport | Forwarding engine: ${if (firestackBundled) "Firestack (gVisor)" else "LocalTunRelay (IPv4/IPv6 TCP + UDP protected forwarding)"}",
                style = MaterialTheme.typography.bodySmall
            )
            if (vpnDetail.isNotBlank()) {
                Text(text = vpnDetail, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}
