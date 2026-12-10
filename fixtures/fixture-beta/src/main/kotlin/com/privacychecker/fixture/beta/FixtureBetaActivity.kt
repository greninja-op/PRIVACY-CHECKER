package com.privacychecker.fixture.beta

import android.app.Activity
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import com.privacychecker.fixture.synthetictracker.NoOpMarker
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import kotlin.concurrent.thread

/**
 * Test fixture Beta:
 * - Bundles [NoOpMarker] in DEX without executing it or generating tracker traffic.
 * - Provides an independent endpoint button to prove Beta succeeds while Alpha is blocked.
 */
class FixtureBetaActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val status = TextView(this).apply { text = "Fixture Beta ready (tracker marker unexecuted)." }
        val hostInput = EditText(this).apply {
            setText("10.0.2.2")
            hint = "Owned test endpoint IP/host"
        }
        val probeBtn = Button(this).apply {
            text = "Call Endpoint as Beta (:8080)"
            setOnClickListener {
                val host = hostInput.text.toString().trim().ifEmpty { "10.0.2.2" }
                val base = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
                val runId = UUID.randomUUID().toString().take(8)
                thread {
                    val code = runCatching {
                        val c = URL("http://$base:8080/api/beta-health?run_id=$runId").openConnection() as HttpURLConnection
                        c.setRequestProperty("X-Run-Id", runId)
                        c.connectTimeout = 2000
                        c.readTimeout = 2000
                        c.responseCode.toString()
                    }.getOrElse { it.javaClass.simpleName }
                    runOnUiThread { status.text = "Beta HTTP ($host) run_id=$runId result=$code" }
                }
            }
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(status)
            addView(hostInput)
            addView(probeBtn)
        })
    }

    @Suppress("unused")
    private fun unexecutedStaticMarkerTag(): String = NoOpMarker.TAG
}
