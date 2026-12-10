package com.privacychecker.fixture.alpha

import android.app.Activity
import android.app.AppOpsManager
import android.os.Build
import android.os.Bundle
import android.os.Trace
import android.widget.Button
import java.util.UUID
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

/**
 * Test fixture Alpha:
 * 1. Declares CAMERA + ACCESS_FINE_LOCATION without requesting them by default (tests declared vs denied).
 * 2. Registers own-app AppOpsManager.OnOpNotedCallback (API 30+) as an own-app auditing fixture only.
 * 3. Sends useful feature traffic + synthetic analytics to a shared owned endpoint to test compatibility cost.
 * 4. Runs an in-app 127.0.0.1:18080 loopback server to prove VpnService loopback blind spots.
 * 5. Sends an encrypted HTTPS probe with known test fields to verify traffic metadata cannot see payloads.
 */
class FixtureAlphaActivity : Activity() {
    @Volatile
    private var loopbackServer: ServerSocket? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val appOps = getSystemService(AppOpsManager::class.java)
            appOps.setOnOpNotedCallback(mainExecutor, object : AppOpsManager.OnOpNotedCallback() {
                override fun onNoted(op: android.app.SyncNotedAppOp) {}
                override fun onSelfNoted(op: android.app.SyncNotedAppOp) {}
                override fun onAsyncNoted(op: android.app.AsyncNotedAppOp) {}
            })
        }

        startLoopbackBridgeServer()

        val statusView = TextView(this).apply { text = "Fixture Alpha ready." }
        val hostInput = EditText(this).apply {
            setText("10.0.2.2")
            hint = "Owned test endpoint IP/host (e.g. 10.0.2.2 or LAN IP)"
        }
        val usefulBtn = Button(this).apply {
            text = "Call Shared Endpoint (Useful + Analytics)"
            setOnClickListener {
                val host = hostInput.text.toString().trim().ifEmpty { "10.0.2.2" }
                val base = formatHostForUrl(host)
                thread {
                    val r1 = sendHttp("http://$base:8080/api/useful?secret_field=alpha_useful_payload")
                    val r2 = sendHttp("http://$base:8080/api/analytics?event=fixture_ping")
                    runOnUiThread { statusView.text = "Shared endpoint ($host): useful=$r1, analytics=$r2" }
                }
            }
        }
        val httpsBtn = Button(this).apply {
            text = "Send Encrypted HTTPS Probe (:8443)"
            setOnClickListener {
                val host = hostInput.text.toString().trim().ifEmpty { "10.0.2.2" }
                val base = formatHostForUrl(host)
                thread {
                    val code = sendFixtureTestHttps("https://$base:8443/api/encrypted?known_secret_field=alpha_tls_secret_42")
                    runOnUiThread { statusView.text = "HTTPS encrypted probe ($host): $code" }
                }
            }
        }
        val udpBtn = Button(this).apply {
            text = "Send UDP Probe (:9090)"
            setOnClickListener {
                val host = hostInput.text.toString().trim().ifEmpty { "10.0.2.2" }
                thread {
                    val reply = sendUdp(host, 9090, "ALPHA_UDP_PROBE")
                    runOnUiThread { statusView.text = "UDP probe ($host): $reply" }
                }
            }
        }
        val loopbackBtn = Button(this).apply {
            text = "Loopback Blind-Spot Probe (127.0.0.1:18080)"
            setOnClickListener {
                thread {
                    val r = sendHttp("http://127.0.0.1:18080/local-bridge?cookie=synthetic_fbp_123")
                    runOnUiThread { statusView.text = "Loopback probe result=$r (200 OK invisible to VpnService)" }
                }
            }
        }
        val cooperativeTraceBtn = Button(this).apply {
            text = "Cooperative ML Trace Run (Perfetto/ATrace)"
            setOnClickListener {
                val host = hostInput.text.toString().trim().ifEmpty { "10.0.2.2" }
                val base = formatHostForUrl(host)
                val runId = UUID.randomUUID().toString().take(8)
                thread {
                    Trace.beginSection("pc_fixture:source_read:$runId")
                    val batterySample = 85
                    Trace.endSection()

                    Trace.beginSection("pc_fixture:transform_bind:$runId")
                    val featureVec = floatArrayOf(batterySample / 100f, 1.0f)
                    Trace.endSection()

                    Trace.beginSection("pc_fixture:inference_run:$runId")
                    val score = featureVec[0] * 0.7f + featureVec[1] * 0.3f
                    Trace.endSection()

                    Trace.beginSection("pc_fixture:serialize_and_send:$runId")
                    val r = sendHttp("http://$base:8080/api/analytics?run_id=$runId&score=$score")
                    Trace.endSection()
                    runOnUiThread { statusView.text = "Cooperative trace run=$runId score=$score http=$r" }
                }
            }
        }

        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(statusView)
            addView(hostInput)
            addView(usefulBtn)
            addView(httpsBtn)
            addView(udpBtn)
            addView(loopbackBtn)
            addView(cooperativeTraceBtn)
        })
    }

    override fun onDestroy() {
        runCatching { loopbackServer?.close() }
        loopbackServer = null
        super.onDestroy()
    }

    private fun startLoopbackBridgeServer() {
        thread(isDaemon = true, name = "FixtureAlphaLoopback") {
            runCatching {
                val srv = ServerSocket(18080, 10, InetAddress.getByName("127.0.0.1"))
                loopbackServer = srv
                while (!srv.isClosed) {
                    val client = srv.accept()
                    runCatching {
                        client.use { s ->
                            s.getInputStream().bufferedReader().readLine()
                            val resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                            s.getOutputStream().write(resp.toByteArray())
                            s.getOutputStream().flush()
                        }
                    }
                }
            }
        }
    }

    private fun formatHostForUrl(host: String): String =
        if (host.contains(':') && !host.startsWith("[")) "[$host]" else host

    private fun sendHttp(urlStr: String): String = runCatching {
        val conn = URL(urlStr).openConnection() as HttpURLConnection
        conn.connectTimeout = 2000
        conn.readTimeout = 2000
        conn.responseCode.toString()
    }.getOrElse { it.javaClass.simpleName }

    private fun sendFixtureTestHttps(urlStr: String): String = runCatching {
        // Test-fixture only: accepts ephemeral self-signed cert from tools/test-endpoint/server.py.
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        val ssl = SSLContext.getInstance("TLS").apply { init(null, trustAll, SecureRandom()) }
        val conn = (URL(urlStr).openConnection() as HttpsURLConnection).apply {
            sslSocketFactory = ssl.socketFactory
            setHostnameVerifier { _, _ -> true }
            connectTimeout = 2500
            readTimeout = 2500
        }
        conn.responseCode.toString()
    }.getOrElse { it.javaClass.simpleName }

    private fun sendUdp(host: String, port: Int, msg: String): String = runCatching {
        DatagramSocket().use { sock ->
            sock.soTimeout = 2000
            val bytes = msg.toByteArray()
            sock.send(DatagramPacket(bytes, bytes.size, InetAddress.getByName(host), port))
            val ack = ByteArray(256)
            val dp = DatagramPacket(ack, ack.size)
            sock.receive(dp)
            String(ack, 0, dp.length)
        }
    }.getOrElse { it.javaClass.simpleName }
}
