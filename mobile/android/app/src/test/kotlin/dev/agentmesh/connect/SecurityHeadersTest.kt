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

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Test

class SecurityHeadersTest {
    @Test
    fun skipsCommentsAndBlankLinesAndSplitsAtTheFirstSeparator() {
        val text = "# a comment\n\nX-Frame-Options: DENY\n  Cache-Control: no-cache  \nX-Example: a: b\n"
        val want = mapOf("X-Frame-Options" to "DENY", "Cache-Control" to "no-cache", "X-Example" to "a: b")
        assertEquals(want, parseHeaders(text))
    }

    @Test
    fun theApkCarriesTheHeadersTheWebAppIsServedWith() {
        // Unit tests run in the module directory; syncPage copies the file into the APK's assets.
        val source = File("../../../internal/webapp/security-headers.txt").readText()
        val apk = File(System.getProperty("generatedWebapp"), "assets/security-headers.txt").readText()
        assertEquals("the APK's security-headers.txt", source, apk)
        assertEquals("DENY", parseHeaders(apk)["X-Frame-Options"])
    }
}
