#![cfg_attr(feature = "ebpf", no_std)]  // no_std seulement pour eBPF

//! Structures partagées entre eBPF et userland

pub mod events;

// Re-export pour faciliter l'utilisation
pub use events::EdrEvent;

// 🆕 Export des constantes pour eBPF
pub use events::{EDR_FLAG_ARGS_TRUNCATED, EDR_FLAG_FILENAME_TRUNCATED, EDR_FLAG_FROM_PROC};