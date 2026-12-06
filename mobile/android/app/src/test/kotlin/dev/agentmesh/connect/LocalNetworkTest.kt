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
import org.junit.Test

class LocalNetworkTest {
    private data class Case(val name: String, val error: String, val granted: Boolean, val asked: Boolean, val want: Boolean)

    @Test
    fun asksForLocalNetworkOnceAfterAndroidRefusesTheLan() {
        val cases = listOf(
            Case("first local network refusal", LOCAL_NETWORK_REFUSED, granted = false, asked = false, want = true),
            Case("already asked this launch", LOCAL_NETWORK_REFUSED, granted = false, asked = true, want = false),
            Case("already granted", LOCAL_NETWORK_REFUSED, granted = true, asked = false, want = false),
            Case("unknown host", "net::ERR_NAME_NOT_RESOLVED", granted = false, asked = false, want = false),
            Case("connection refused", "net::ERR_CONNECTION_REFUSED", granted = false, asked = false, want = false),
            Case("empty description", "", granted = false, asked = false, want = false),
        )
        for (c in cases) {
            assertEquals(c.name, c.want, asksForLocalNetwork(c.error, c.granted, c.asked))
        }
    }
}
