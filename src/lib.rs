//! Gemeinsame Grundlage der `FlagMe`-Services (AD-36, AD-54).

pub mod caller;
pub mod client;
pub mod context;
#[cfg(feature = "db")]
pub mod db;
pub mod health;
pub mod listen;
pub mod logging;
pub mod rejection;
pub mod secrets;
pub mod server;
pub mod settings;
pub mod shutdown;

pub use flagme_contracts as contracts;
