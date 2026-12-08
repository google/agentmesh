// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package dev.agentmesh.connect

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.WindowInsets
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.webkit.WebViewAssetLoader
import java.io.FileNotFoundException

/** One WebView that runs the web app bundled in the APK. */
class MainActivity : Activity() {
    private lateinit var web: WebView

    // The enrollment the page was last opened with, loaded again once the local network is allowed.
    private var fragment: String? = null
    private var askedForLocalNetwork = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WebView.setWebContentsDebuggingEnabled(applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0)
        web = WebView(this)
        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        web.settings.allowFileAccess = false
        web.settings.allowContentAccess = false
        val headers = assets.open("security-headers.txt").bufferedReader().use { parseHeaders(it.readText()) }
        web.webViewClient = PageClient(pageLoader(headers))
        web.setOnApplyWindowInsetsListener { view, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        setContentView(web)
        // Keeps a pasted token out of the Recents thumbnail.
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        fragment = if (savedInstanceState == null) enrollment(intent) else null
        web.loadUrl(PAGE_URL + fragment.orEmpty())
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        enrollment(intent)?.let {
            fragment = it
            web.loadUrl(PAGE_URL + it)
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        if (requestCode != REQUEST_LOCAL_NETWORK) return
        val pendingFragment = fragment
        fragment = null
        if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            Log.i(TAG, "local network allowed; reloading the page")
            web.loadUrl(PAGE_URL + pendingFragment.orEmpty())
        } else {
            Log.w(TAG, "local network refused; a mesh on the LAN stays unreachable")
            Toast.makeText(this, "To reach a mesh on your local network, allow Nearby devices for this app in Settings.", Toast.LENGTH_LONG).show()
        }
    }

    override fun onDestroy() {
        web.destroy()
        super.onDestroy()
    }

    /** The page fragment a shared text or a scanned code carries, read once. */
    private fun enrollment(intent: Intent): String? {
        // Reopening the task from Recents delivers the launching intent again.
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return null
        val text = when (intent.action) {
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT)
            else -> intent.getStringExtra(EXTRA_ENROLLMENT)
        } ?: return null
        intent.removeExtra(Intent.EXTRA_TEXT)
        intent.removeExtra(EXTRA_ENROLLMENT)
        val fragment = pageFragment(text)
        if (fragment == null) {
            Log.w(TAG, "refused an enrollment text: no mesh://enroll code or link with a token")
            Toast.makeText(this, "That is not an Agent Mesh enrollment code or link.", Toast.LENGTH_LONG).show()
        }
        return fragment
    }

    private fun pageLoader(headers: Map<String, String>) = WebViewAssetLoader.Builder()
        .addPathHandler("/") { path ->
            val type = CONTENT_TYPES[path.substringAfterLast('.', "")]
            try {
                if (type == null) throw FileNotFoundException(path)
                WebResourceResponse(type, "utf-8", 200, "OK", headers, assets.open("page/$path"))
            } catch (e: FileNotFoundException) {
                WebResourceResponse("text/plain", "utf-8", 404, "Not Found", headers, "Not Found".byteInputStream())
            }
        }
        .build()

    private inner class PageClient(private val loader: WebViewAssetLoader) : WebViewClient() {
        override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? =
            loader.shouldInterceptRequest(request.url)

        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val url = request.url
            if (isInternalPageUri(url.scheme, url.host, WebViewAssetLoader.DEFAULT_DOMAIN)) return false
            if (!isAllowedExternalScheme(url.scheme)) {
                Log.w(TAG, "refused external navigation to disallowed scheme: ${url.scheme}")
                return true
            }
            val external = Intent(Intent.ACTION_VIEW, url).addCategory(Intent.CATEGORY_BROWSABLE)
            try {
                startActivity(external)
            } catch (e: ActivityNotFoundException) {
                Log.w(TAG, "no browser available to open external URL", e)
            }
            return true
        }

        override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
            val granted = checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED
            if (!asksForLocalNetwork(error.description, granted, askedForLocalNetwork)) return
            askedForLocalNetwork = true
            Log.i(TAG, "Android refused a request to the local network; asking for the permission")
            requestPermissions(arrayOf(Manifest.permission.ACCESS_LOCAL_NETWORK), REQUEST_LOCAL_NETWORK)
        }
    }

    companion object {
        const val EXTRA_ENROLLMENT = "dev.agentmesh.connect.ENROLLMENT"
        private const val TAG = "AgentMesh"
        private const val REQUEST_LOCAL_NETWORK = 1
        private val PAGE_URL = "https://${WebViewAssetLoader.DEFAULT_DOMAIN}/index.html"

        // The content types internal/webapp/app.go serves the page with.
        private val CONTENT_TYPES = mapOf(
            "html" to "text/html", "js" to "text/javascript", "mjs" to "text/javascript", "css" to "text/css",
            "json" to "application/json", "wasm" to "application/wasm", "png" to "image/png",
        )
    }
}
