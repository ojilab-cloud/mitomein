//! GitHub App manifest input and local browser callback boundaries.
pub mod loopback;
pub mod manifest;

pub use loopback::{Loopback, WaitError};
pub use manifest::{InvalidInput, Manifest, OrgLogin};
