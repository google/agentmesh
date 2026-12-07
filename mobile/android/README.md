# Agent Mesh Connect for Android

A WebView around the web app (`internal/webapp/public`). The APK bundles the page and its SDK bundle
and serves them at `https://appassets.androidplatform.net/` with the web app's security headers. All
node logic and all UI stay in the page. The app publishes nothing.

A scanned `mesh://enroll?server=…&token=…` code, or a shared link with `#server=…&token=…`, opens the
page with that fragment, and the page asks to join.

## Build

JDK 17 or newer, `ANDROID_HOME` pointing at an Android SDK, and Node.js 22 for the SDK bundle.

```bash
make android-test    # JVM unit tests
make android-apk     # bin/agentmesh-connect-debug.apk
make android-e2e     # joins the debug app on a running emulator to a local agentmesh-one; needs bats
```

A debug build installs as `dev.agentmesh.connect.debug`, beside a release build, enables WebView
DevTools (`chrome://inspect`) and allows plain http to `127.0.0.1`. `make android-e2e` relies on that:
`adb reverse` makes the host's agentmesh-one the emulator's `127.0.0.1`. The test clears the debug app's
data, so it fails on anything but an emulator.
