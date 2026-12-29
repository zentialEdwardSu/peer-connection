//! Rust entry point for Android apps linking this crate into their own cdylib.
use super::{
    Handle, Scope, close,
    discovery::RadioAdmission,
    invalid, message,
    nearby::{BluetoothConfig, NearbyRoute},
    open_scope,
};
use crate::{AndroidPlatform, rfcomm::with_env};
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JClass, JObject, JString, JValue},
};
use peer_platform::{
    LocalInterfaceLease, WifiRole, WirelessAttempt, WirelessDriver, bluetooth::RfcommProvider,
};
use peer_runtime::{PeerRuntime, SessionPaths, bootstrap::WifiDirectOptions};
use std::{io, sync::Arc};

/// An application context that can be moved from an Activity callback to a worker.
/// Holds no Activity, `WebView`, thread-local JNI environment or local JNI reference.
pub struct AndroidContext {
    vm: JavaVM,
    application: GlobalRef,
}

impl AndroidContext {
    /// Capture the application context from an Android Context or Activity.
    ///
    /// # Errors
    /// Returns an error if the VM or application context is unavailable.
    pub fn from_activity(env: &mut JNIEnv<'_>, activity: &JObject<'_>) -> io::Result<Self> {
        let vm = env.get_java_vm().map_err(message)?;
        let application = with_env(&vm, "get the application context", |env| {
            let app = env
                .call_method(
                    activity,
                    "getApplicationContext",
                    "()Landroid/content/Context;",
                    &[],
                )?
                .l()?;
            env.new_global_ref(app)
        })?;
        if application.as_obj().is_null() {
            return Err(invalid("no Android application context"));
        }
        Ok(Self { vm, application })
    }
}

/// Owns an Android runtime, its protected identity and the JNI callbacks used by
/// the platform. Keep it alive through connection shutdown and discovery cleanup.
pub struct AndroidSdk {
    handle: Handle,
    scope: Scope,
}

impl AndroidSdk {
    /// Open a Rust-owned runtime off the UI thread. Pass the library name used by
    /// System.loadLibrary, and one directory name under Context.noBackupFilesDir.
    /// Package the SDK bindings built with -Ppeer.android.skipNative in the app.
    ///
    /// Explicitly opt in to verified Wi-Fi roles. The consent callback runs on a
    /// worker and must observe the attempt's cancellation and deadline.
    ///
    /// # Errors
    /// Fails if the bindings or identity cannot be loaded or the requested
    /// directory, native library or Wi-Fi roles are invalid.
    pub fn open(
        context: &AndroidContext,
        library: &str,
        directory: &str,
        verified_roles: &[WifiRole],
        consent: impl Fn(&WirelessAttempt, WifiRole) -> bool + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let roles = role_mask(verified_roles)?;
        let vm = &context.vm;
        let application = context.application.as_obj();
        // A native worker has the boot class loader. Resolve the binding through
        // the application so callers need no Android-specific class lookup code.
        let adapter = with_env(vm, "load Android SDK bindings", |env| {
            let loader = env
                .call_method(
                    application,
                    "getClassLoader",
                    "()Ljava/lang/ClassLoader;",
                    &[],
                )?
                .l()?;
            let name = env.new_string("io.peerconnection.android.AndroidPlatform")?;
            let class = JClass::from(
                env.call_method(
                    loader,
                    "loadClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;",
                    &[(&name).into()],
                )?
                .l()?,
            );
            let library = env.new_string(library)?;
            let adapter = env.call_static_method(class, "forRust",
                "(Landroid/content/Context;Ljava/lang/String;)Lio/peerconnection/android/AndroidPlatform;",
                &[application.into(), (&library).into()])?.l()?;
            env.new_global_ref(adapter)
        })?;
        let result = (|| {
            let (java_vm, directory, flags) = with_env(vm, "configure Android SDK", |env| {
                let dir = env.new_string(directory)?;
                let path = JString::from(
                    env.call_method(
                        adapter.as_obj(),
                        "identityDirectory",
                        "(Ljava/lang/String;)Ljava/lang/String;",
                        &[(&dir).into()],
                    )?
                    .l()?,
                );
                let path: String = env.get_string(&path)?.into();
                let flags = env
                    .call_method(adapter.as_obj(), "rustFlags", "(I)I", &[JValue::Int(roles)])?
                    .i()?;
                Ok((env.get_java_vm()?, path, flags))
            })?;
            let (handle, mut scope) = open_scope(
                java_vm,
                adapter.clone(),
                &directory,
                flags,
                Some(Box::new(consent)),
            )
            .map_err(message)?;
            scope.runtime = BluetoothConfig::default().runtime(&scope);
            Ok(Self { handle, scope })
        })();
        if result.is_err() {
            let _ = with_env(vm, "close Android adapter", |env| {
                env.call_method(adapter.as_obj(), "close", "()V", &[])?.v()
            });
        }
        result
    }

    /// The same protected peer runtime used by the Android callbacks.
    #[must_use]
    pub fn runtime(&self) -> &PeerRuntime {
        &self.scope.runtime
    }

    /// Apply caller-specified health timers and recovery paths to the Rust runtime.
    #[must_use]
    pub fn with_session_paths(mut self, paths: SessionPaths) -> Self {
        self.scope.runtime = self.scope.runtime.with_session_paths(paths);
        self
    }

    /// Select the current Wi-Fi LAN and check current permissions and radio
    /// availability. Keep the returned guard through the entire discovery round
    /// and connection. A later call re-reads permissions and network state.
    ///
    /// # Errors
    /// Returns an error on a callback failure, invalid route or busy radio.
    pub fn routes(&self) -> io::Result<AndroidRoutes<'_>> {
        let platform = &self.scope.app.platform;
        let sources = platform
            .java(|env, adapter| env.call_method(adapter, "nearbySources", "()I", &[])?.i())?;
        let lan = NearbyRoute::current(platform)?;
        let radio = (sources & 1 != 0)
            .then(|| RadioAdmission::acquire(&self.scope.app))
            .transpose()?;
        let direct = radio.is_some()
            && sources & 2 != 0
            && !platform.wireless().capabilities().roles.is_empty();
        let classic = if sources & 4 != 0 {
            Some(Arc::new(platform.rfcomm()?) as Arc<dyn RfcommProvider>)
        } else {
            None
        };
        Ok(AndroidRoutes {
            platform,
            lan,
            radio,
            direct,
            classic,
        })
    }
}

impl Drop for AndroidSdk {
    fn drop(&mut self) {
        close(self.handle);
    }
}

/// Owns the SDK's Wi-Fi loss subscription and exclusive BLE reservation.
/// Drop after shutting down the connection and stopping discovery.
pub struct AndroidRoutes<'a> {
    platform: &'a Arc<AndroidPlatform>,
    lan: Option<(Arc<NearbyRoute>, u8)>,
    radio: Option<RadioAdmission>,
    direct: bool,
    classic: Option<Arc<dyn RfcommProvider>>,
}

impl AndroidRoutes<'_> {
    /// Release the discovery radio slot but retain network-loss notifications
    /// until the consumer of the connected route drops the returned guard.
    #[must_use]
    pub fn into_lan_monitor(self) -> impl Send + 'static + use<> {
        self.lan
    }

    /// An Android Network-bound interface and its IPv4 prefix length.
    #[must_use]
    pub fn lan(&self) -> Option<(Arc<dyn LocalInterfaceLease>, u8)> {
        self.lan
            .as_ref()
            .map(|(route, prefix)| (route.lease.clone() as Arc<dyn LocalInterfaceLease>, *prefix))
    }

    /// The BLE driver when both discovery roles can run.
    #[must_use]
    pub fn ble(&self) -> Option<Arc<AndroidPlatform>> {
        self.radio.as_ref().map(|_| self.platform.clone())
    }

    /// Classic Inquiry/SDP and RFCOMM when Bluetooth and its permissions are available.
    #[must_use]
    pub fn classic(&self) -> Option<Arc<dyn RfcommProvider>> {
        self.classic.clone()
    }

    /// Wi-Fi Direct options restricted to the verified roles and current permissions.
    #[must_use]
    pub fn wifi_direct(&self) -> Option<WifiDirectOptions> {
        self.direct
            .then(|| WifiDirectOptions::new(Arc::new(self.platform.wireless())))
    }
}

fn role_mask(roles: &[WifiRole]) -> io::Result<i32> {
    roles.iter().try_fold(0, |mask, role| {
        Ok(mask
            | match role {
                WifiRole::P2pGo => 1,
                WifiRole::LegacySta => 2,
                WifiRole::P2pClient => 8,
                WifiRole::SoftAp => return Err(invalid("unsupported Android Wi-Fi role")),
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_opt_in_and_never_imply_other_roles() {
        assert_eq!(role_mask(&[]).unwrap(), 0);
        assert_eq!(
            role_mask(&[WifiRole::LegacySta, WifiRole::LegacySta]).unwrap(),
            2
        );
        assert_eq!(
            role_mask(&[WifiRole::P2pGo, WifiRole::P2pClient]).unwrap(),
            9
        );
        assert!(role_mask(&[WifiRole::SoftAp]).is_err());
    }
}
