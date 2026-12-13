//! Linux network enumeration, socket routing, and dedicated-radio wireless leases.
#![cfg(target_os = "linux")]

mod control;
mod driver;
mod echo;
mod journal;
mod network;

pub use control::{EndpointProbe, probe_endpoint};
pub use driver::{LinuxDriver, LinuxOptions};
pub use echo::Ipv4GatewayProbe;
pub use network::{
    BoundInterface, Interface, Ipv4Gateway, default_ipv4_gateway, default_ipv4_gateway_for,
    interfaces, is_group_interface, is_usb_network_interface,
};
