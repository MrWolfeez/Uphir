// shared/mod.rs - Module partagé entre eBPF et userland

pub mod events;

// Re-export pour faciliter l'import
pub use events::ExecveEvent;
