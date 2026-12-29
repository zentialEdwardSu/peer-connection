# Embedding the Android platform in a Rust app

Link `peer-platform-android` into the app's `cdylib` alongside `peer-runtime` from the same checkout. Build the Kotlin bindings from `bindings/android` with `./gradlew assembleRelease -Ppeer.android.skipNative=true`. Add the resulting AAR and its coroutine and Nordic BLE runtime dependencies to the app. The AAR supplies the Android manifest and callback classes. The app library exports the JNI functions and owns the only handle registry.

Capture `AndroidContext::from_activity(env, activity)` in an Android JNI callback. The result holds the application context and can be moved to a worker thread. Call `AndroidSdk::open` on that thread with the host library name, a directory name under `noBackupFilesDir`, the Wi-Fi roles verified on the target hardware and a consent callback. Use the original directory name when migrating an existing identity. The SDK uses the same Android Keystore protection as the Kotlin client. Load a single native library per process.

```rust,no_run
use peer_platform_android::{AndroidContext, AndroidSdk};
use peer_runtime::{DiscoveryOptions, PeerSdk};

async fn discover(context: AndroidContext) -> Result<(), Box<dyn std::error::Error>> {
    // An app with no verified Wi-Fi Direct roles can still use its existing LAN.
    let android = AndroidSdk::open(&context, "my_app", "peer-v5", &[], |_, _| false)?;
    let routes = android.routes()?;
    let Some((lease, prefix)) = routes.lan() else { return Ok(()) };
    let mut sdk = PeerSdk::lan(android.runtime().clone(), lease, prefix);
    let options = DiscoveryOptions { udp: true, ble: false };
    let discovery = sdk.discover_with_options(options).await?;
    // Pass discovery to the app's picker and shut down any selected connection.
    discovery.stop().await?;
    sdk.stop_discovery().await?;
    Ok(())
}
```

For automatic routing use `routes.ble()`, `routes.lan()` and `routes.wifi_direct()` with the ordinary `PeerSdk` constructors. Keep the routes guard alive until the connection and discovery have shut down. Dropping it releases the Bluetooth reservation and the network subscription. Reacquire it after network or permission changes. The consent callback receives the live wireless attempt and requested role. Check the deadline and cancellation while awaiting a user decision.

The existing standalone Kotlin AAR build still packages `libpeer_platform_android.so` by default. Run `./gradlew testDebugUnitTest hostJniSmoke -Ppeer.android.skipNative=true` to exercise the standalone JNI bridge with the desktop test adapter.
