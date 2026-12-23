#![doc = include_str!("../README.md")]
#![deny(unsafe_op_in_unsafe_fn)]

mod android;
mod jni_api;
mod rfcomm;
mod sockets;

pub use android::{AndroidPlatform, AndroidWirelessDriver};
pub use jni_api::{AndroidContext, AndroidRoutes, AndroidSdk};
pub use rfcomm::AndroidRfcomm;
