//! Lodeline Phase 2 sender process.
//!
//! See `docs/install-server.md` for how the sender runs and enrolls.

pub mod agent_ipc;
pub mod batch_reader;
pub mod cli;
pub mod config;
pub mod control_task;
pub mod csr;
pub mod data_task;
pub mod dead_letter;
pub mod doctor;
pub mod enroll;
pub mod heartbeat;
pub mod manifest;
pub mod renew;
pub mod runtime;
pub mod state;
pub mod transport;
pub mod wire;
