# Kaisen for Android

Build from the repository root with JDK 17, Android SDK Platform 35, NDK
27.3.13750724, cargo-ndk and the aarch64-linux-android Rust target installed.

```sh
./scripts/build-android.sh
(cd android && ./gradlew assembleDebug)
```

The first command builds the ARM64 shared library with native Tailscale and
generates matching Kotlin bindings. Run it again after Rust or UniFFI changes.
The script respects ANDROID_HOME and ANDROID_NDK_HOME and defaults to the
macOS SDK installation. For Gradle, set ANDROID_HOME to the SDK directory
or set sdk.dir in android/local.properties.

The debug APK is written to app/build/outputs/apk/debug/app-debug.apk under
this directory. Install on an ARM64 Android 8.0 or newer device. Enable the
switch on the Tunnel tab and approve the system VPN prompt. Reconnect after
editing settings to apply them.
