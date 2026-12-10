package com.privacychecker.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.privacychecker.core.model.EvidenceSource
import com.privacychecker.core.model.VpnEnforcementState

@Composable
fun PrivacyCheckerTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = lightColorScheme(
            primary = Color(0xFF0F4C81),
            secondary = Color(0xFF2E6F40),
            tertiary = Color(0xFFB45309)
        ),
        content = content
    )
}

@Composable
fun EvidenceBadge(source: EvidenceSource, modifier: Modifier = Modifier) {
    val bg = when (source) {
        EvidenceSource.OS_REPORTED -> Color(0xFFE0F2FE)
        EvidenceSource.CODE_MATCH -> Color(0xFFFEF3C7)
        EvidenceSource.OBSERVED_CONNECTION -> Color(0xFFDCFCE7)
        EvidenceSource.DEVELOPER_DISCLOSURE -> Color(0xFFF3E8FF)
        EvidenceSource.INFERRED -> Color(0xFFE2E8F0)
        EvidenceSource.UNKNOWN -> Color(0xFFFEE2E2)
    }
    Surface(
        color = bg,
        shape = MaterialTheme.shapes.small,
        modifier = modifier
    ) {
        Text(
            text = source.displayLabel,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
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
    val containerColor = when (vpnState) {
        VpnEnforcementState.ACTIVE_ENFORCEMENT -> Color(0xFFDCFCE7)
        VpnEnforcementState.MONITORING -> Color(0xFFE0F2FE)
        VpnEnforcementState.DEGRADED_COVERAGE -> Color(0xFFFEF3C7)
        VpnEnforcementState.PAUSED -> Color(0xFFE2E8F0)
        VpnEnforcementState.STOPPED -> Color(0xFFFEE2E2)
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = containerColor),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                text = "Firewall State: ${vpnState.displayLabel}",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold
            )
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
