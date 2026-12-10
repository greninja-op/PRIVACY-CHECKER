package com.privacychecker.core.inspector

import kotlinx.serialization.Serializable

@Serializable
data class TrackerRulesBundle(
    val schemaVersion: Int,
    val provenance: String,
    val rules: List<TrackerRuleDefinition>
)

@Serializable
data class TrackerRuleDefinition(
    val id: String,
    val name: String,
    val category: String,
    val prefixes: List<String>,
    val associatedDomains: List<String> = emptyList()
)
