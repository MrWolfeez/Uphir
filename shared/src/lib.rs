#![cfg_attr(feature = "ebpf", no_std)]  // no_std seulement pour eBPF

//! Structures partagées entre eBPF et userland

pub mod events;

// Re-export pour faciliter l'utilisation
pub use events::EdrEvent;