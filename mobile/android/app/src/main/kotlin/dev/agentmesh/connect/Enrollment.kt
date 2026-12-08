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

import java.net.URI
import java.net.URISyntaxException

/**
 * The page fragment for a scanned or shared enrollment code: `#server=…&token=…` from a
 * `mesh://enroll?…` code or a link to the web app. The page parses and checks it, so this only finds it.
 */
internal fun pageFragment(text: String): String? {
    for (word in text.trim().split(Regex("\\s+"))) {
        val uri = try {
            URI(word)
        } catch (e: URISyntaxException) {
            continue
        }
        val params = when {
            uri.scheme.equals("mesh", ignoreCase = true) && uri.host == "enroll" -> uri.rawQuery
            uri.scheme.equals("https", ignoreCase = true) -> uri.rawFragment
            else -> null
        }
        if (params != null && params.split('&').any { it.startsWith("token=") }) return "#$params"
    }
    return null
}

/** True only for HTTPS navigations targeting the bundled WebViewAssetLoader origin. */
internal fun isInternalPageUri(scheme: String?, host: String?, defaultDomain: String): Boolean =
    scheme.equals("https", ignoreCase = true) && host.equals(defaultDomain, ignoreCase = true)

/** True only for http(s) links permitted to open in an external browser via ACTION_VIEW. */
internal fun isAllowedExternalScheme(scheme: String?): Boolean =
    scheme.equals("https", ignoreCase = true) || scheme.equals("http", ignoreCase = true)
