#![doc = "Android V5 JNI and platform adapters."]
#![deny(unsafe_op_in_unsafe_fn)]

mod android;
mod jni_api;
mod rfcomm;
mod sockets;

pub use android::{AndroidPlatform, AndroidWirelessDriver};
pub use rfcomm::AndroidRfcomm;
