#![cfg_attr(not(feature = "std"), no_std)]

//! Shared ABI definitions for Uphir's eBPF and userspace components.

pub mod events;

#[cfg(feature = "std")]
pub use events::{parse_execve_event, EventParseError};
pub use events::{
    ExecveEvent, EXECVE_EVENT_ABI_VERSION, EXECVE_EVENT_ALIGN, EXECVE_EVENT_COMM_OFFSET,
    EXECVE_EVENT_FLAGS_OFFSET, EXECVE_EVENT_PID_OFFSET, EXECVE_EVENT_SIZE,
    EXECVE_EVENT_SUPPORTED_FLAGS, EXECVE_EVENT_TIMESTAMP_NS_OFFSET, EXECVE_EVENT_UID_OFFSET,
    TASK_COMM_LEN,
};
