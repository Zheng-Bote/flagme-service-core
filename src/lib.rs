//! Gemeinsame Grundlage der `FlagMe`-Services (AD-36, AD-54).

#[cfg(feature = "db")]
pub mod db;
pub mod health;
pub mod listen;
pub mod secrets;
pub mod settings;
pub mod shutdown;

pub use flagme_contracts as contracts;
