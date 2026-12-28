//! Local workload execution. Authentication and transport belong to the caller.
pub mod broker;
pub mod command;
pub mod config;
pub mod delegation;
pub mod exec;
pub mod flow;
pub mod git;
pub mod github;
#[cfg(target_os = "linux")]
pub mod guest_fetch;
#[cfg(target_os = "linux")]
pub mod guest_key;
pub mod report;
#[cfg(target_os = "linux")]
pub mod runtime_store;
pub mod session;
pub mod stored_session;
