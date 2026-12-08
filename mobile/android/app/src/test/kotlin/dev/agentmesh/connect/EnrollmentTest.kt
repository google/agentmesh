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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EnrollmentTest {
    @Test
    fun pageFragmentFindsTheServerAndTokenInEveryEnrollmentForm() {
        val cases = listOf(
            "scanned mesh code" to "mesh://enroll?server=https%3A%2F%2Fmesh.example.com&token=abc" to
                "#server=https%3A%2F%2Fmesh.example.com&token=abc",
            "mesh code with an unencoded server" to "mesh://enroll?server=https://mesh.example.com&token=abc" to
                "#server=https://mesh.example.com&token=abc",
            "web app link" to "https://app.example.com/#server=https%3A%2F%2Fmesh.example.com&token=abc" to
                "#server=https%3A%2F%2Fmesh.example.com&token=abc",
            "link inside shared prose" to "Join my mesh:\n https://app.example.com/#token=abc thanks" to "#token=abc",
            "code with spaces around it" to "  mesh://enroll?token=abc  " to "#token=abc",
            "upper-case scheme" to "MESH://enroll?token=abc" to "#token=abc",
            "mesh code without a token" to "mesh://enroll?server=https://mesh.example.com" to null,
            "link without a token" to "https://app.example.com/#server=https://mesh.example.com" to null,
            "token in a query, not the fragment" to "https://app.example.com/?token=abc" to null,
            "token parameter with a longer name" to "mesh://enroll?mytoken=abc" to null,
            "another mesh host" to "mesh://other?token=abc" to null,
            "plain http link" to "http://app.example.com/#token=abc" to null,
            // Its pairing code is typed into the Agents tab; a scanned pairing QR code opens the browser.
            "ACP pairing link" to "https://app.example.com/#server=https%3A%2F%2Fmesh.example.com&acp=12D3KooWExample/devbox&pair_code=123456" to null,
            "bare token" to "abc" to null,
            "empty text" to "" to null,
        )
        for ((input, want) in cases) {
            val (name, text) = input
            assertEquals("$name: pageFragment(\"$text\")", want, pageFragment(text))
        }
    }

    @Test
    fun navigationPolicyRequiresHttpsForAppOriginAndHttpOrHttpsForExternalIntents() {
        val domain = "appassets.androidplatform.net"
        assertTrue(isInternalPageUri("https", domain, domain))
        assertFalse(isInternalPageUri("http", domain, domain))
        assertFalse(isInternalPageUri("intent", domain, domain))
        assertFalse(isInternalPageUri("https", "evil.example", domain))

        assertTrue(isAllowedExternalScheme("https"))
        assertTrue(isAllowedExternalScheme("http"))
        assertFalse(isAllowedExternalScheme("intent"))
        assertFalse(isAllowedExternalScheme("file"))
        assertFalse(isAllowedExternalScheme("content"))
        assertFalse(isAllowedExternalScheme("javascript"))
        assertFalse(isAllowedExternalScheme(null))
    }
}
