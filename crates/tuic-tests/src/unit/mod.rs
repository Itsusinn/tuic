//! Isolated protocol, configuration and source-contract unit tests.

mod client_defaults;
mod codec_boundaries;
mod ipv6_contract;
mod port_audit;
mod protocol;
#[path = "../../tests/support/wire_capture.rs"]
mod wire_capture;
