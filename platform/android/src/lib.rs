#![doc = "Android V5 JNI and platform adapters."]
#![deny(unsafe_op_in_unsafe_fn)]

mod android;
mod ble_diagnostic;
mod jni_api;
mod sockets;

pub use android::{AndroidPlatform, AndroidWirelessDriver};
