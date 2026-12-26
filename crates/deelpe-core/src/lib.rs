//! Platform-independent core of de-el-pe: event model, configuration,
//! correlation. Knows no sensors and no platform.

pub mod access;
pub mod agent;
#[cfg(feature = "net")]
pub mod agentlog;
pub mod allow;
pub mod central;
pub mod config;
pub mod content;
pub mod copies;
pub mod correlate;
pub mod enforce;
pub mod event;
#[cfg(feature = "extract")]
pub mod extract;
pub mod identity;
pub mod inbound;
pub mod learn;
#[cfg(feature = "net")]
pub mod net;
pub mod netaddr;
pub mod path;
pub mod pipeline;
#[cfg(feature = "signing")]
pub mod protect;
pub mod quarantine;
pub mod rules;
#[cfg(feature = "net")]
pub mod session;
#[cfg(feature = "signing")]
pub mod signing;
#[cfg(feature = "net")]
pub mod update;
