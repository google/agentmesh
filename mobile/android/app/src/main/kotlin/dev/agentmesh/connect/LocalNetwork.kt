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

/** How the WebView reports a request Android 17 refused because the app lacks ACCESS_LOCAL_NETWORK. */
internal const val LOCAL_NETWORK_REFUSED = "net::ERR_LOCAL_NETWORK_PERMISSION_MISSING"

/**
 * Whether a failed page request should make the shell ask for the local network permission. Only a mesh
 * on the LAN needs it, so the shell asks after Android refuses one, once per launch.
 */
internal fun asksForLocalNetwork(error: CharSequence, granted: Boolean, asked: Boolean): Boolean =
    error == LOCAL_NETWORK_REFUSED && !granted && !asked
