---
title: "Agent Mesh Connect (Android)"
linkTitle: "Agent Mesh Connect"
weight: 3
aliases:
  - /docs/user/mobile-app/
  - /docs/development/mobile/
---

{{% alert title="Preview" color="warning" %}}
Agent Mesh Connect supports Android only. There is no iOS app. Its screens
may change.
{{% /alert %}}

{{% alert title="Looking for iOS or remote coding-agent supervision?" color="info" %}}
On iOS, use the [Agent Mesh Connect web app](../webapp/) in Safari. To supervise
remote coding agents (ACP), use the **Agents** tab, in the app or in the web app,
as described in the
[Remote coding agents (ACP) mobile guide](../../guides/acp/#mobile-integration-ios-and-android).
{{% /alert %}}

Agent Mesh Connect for Android runs the
[Agent Mesh Connect web app](../webapp/) inside an Android app. The app
carries the page and the JavaScript SDK, so it needs no web server. A phone
enrolled this way is a member like any other. It has a key, a credential and
a peer ID, which the app calls the **Node ID**. The phone calls services on
the mesh and offers none.

## Join the mesh from a phone

You need an Android 10 or newer phone and a mesh with an `https` address.

1. Start a mesh with an `https` address. With `agentmesh-one`, a Cloudflare
   quick tunnel needs no account:

   ```bash
   agentmesh-one --data-dir ~/agentmesh-one --tunnel cloudflare --tunnel-install
   ```

   Expect: the banner shows the mesh's address on its **API URL** line, and a
   QR code with a `mesh://enroll?server=…&token=…` code under it.

2. Install Agent Mesh Connect on the phone. To build it, see
   [Build the app](#build-the-app).

3. Scan the QR code with the phone's camera.

   Expect: Android offers to open the code in Agent Mesh Connect.

4. Open it.

   Expect: a dialog that names the mesh's address. Check that the address is
   the **API URL** from the banner, then tap **Join**.

   Expect: the dashboard shows **Node is Running**, the **Node ID** and, under
   **Connections**, at least one router.

The startup QR code admits one device. For another phone, or when a code has
expired or been used, mint a new one while the mesh runs. Use the **API URL**
from the banner:

```bash
agentmesh-one token qr --data-dir ~/agentmesh-one --server <API URL> --autonomous-recovery
```

[Keep the phone in the mesh](#keep-the-phone-in-the-mesh) explains
`--autonomous-recovery`.

A code reaches the app in two more ways:

- Share a `mesh://enroll` code, or a web app link with `#server=…&token=…`,
  from another app to **Agent Mesh Connect**.
- Paste it into **Enrollment link, code or token**, then tap **Join with
  token**.

The code carries a single-use token. Keep it and the QR code out of
screenshots and chats.

### A mesh on your local network

Android 17 blocks addresses on the local network for an app until the user
allows it. If the mesh's address is on your local network, the app asks for
the **Nearby devices** permission the first time Android blocks a request.
Tap **Allow**.

Expect: the app reloads the page, and the dialog to join comes back.

If you tapped **Don't allow**, allow **Nearby devices** for Agent Mesh
Connect in the phone's settings, then open the app again. A mesh on a public
address never needs this permission.

## Keep the phone in the mesh

The node runs only while the app is open. When the phone sleeps, Android
pauses the app, and the phone leaves the mesh within minutes. It rejoins when
you open the app again, with the same Node ID.

The mesh rotates its signing key every 24 hours and keeps the old key for one
more hour. A member that is online renews its credential right after a
rotation. A phone that is closed through a rotation and the hour after it
cannot renew, and the app then shows **The mesh no longer accepts this
device**. That can happen after only one hour closed.

To let phones come back on their own, mint their codes with
`--autonomous-recovery`, as in [Join the mesh from a phone](#join-the-mesh-from-a-phone).
A phone enrolled with such a code renews on its own key after any time
closed. The risk is that a lost phone keeps renewing until an operator bans
it in the console.

Without `--autonomous-recovery`, rejoin with a new code: scan it, or paste it
and tap **Join with token**, then **Join**. The phone keeps its Node ID.

## What the app adds to the web app

The screens, **Unenroll / Clear Identity**, and where the identity lives are
the same as in the [web app](../webapp/#what-the-screens-show). The app
differs in these ways:

| Topic | Agent Mesh Connect for Android |
| --- | --- |
| Page | Part of the app. A new page needs a new app version. |
| Enrollment | A scanned or shared `mesh://enroll` code opens the dialog to join. |
| Sign in | Not available. The provider's page opens in the browser, which cannot return to the app. Join with a code or token. |
| Local agent | Not offered, as on any device whose only pointer is a touch screen. |
| Recent apps | On Android 13 and newer, the app's preview in the recent apps screen stays blank, so a pasted token does not show there. |
| Identity | Kept in the app's storage. Clearing the app's storage or uninstalling the app deletes it. |

## Build the app

You need JDK 17 or newer, `ANDROID_HOME` set to an Android SDK, and Node.js
22 for the SDK bundle.

1. Run the unit tests:

   ```bash
   make android-test
   ```

   Expect: `BUILD SUCCESSFUL`.

2. Build the app:

   ```bash
   make android-apk
   ```

   Expect: `bin/agentmesh-connect-debug.apk`.

3. Install it on a phone with USB or wireless debugging on:

   ```bash
   adb install bin/agentmesh-connect-debug.apk
   ```

   Expect: `Success`.

A debug build installs as `dev.agentmesh.connect.debug`, beside a release
build. It lets `chrome://inspect` on a computer open the page's developer
tools.
