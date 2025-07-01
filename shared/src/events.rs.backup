// shared/events.rs - Structures d'événements EDR

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EdrEvent {
    pub timestamp_ns: u64,  // Timestamp en nanosecondes (bpf_ktime_get_ns)
    pub pid: u32,          // Process ID 
    pub tgid: u32,         // Thread Group ID (PID du processus principal)
    pub uid: u32,          // User ID
    pub gid: u32,          // Group ID  
    pub comm: [u8; 16],    // Nom du binaire (limité à 16 caractères par le kernel)
}

impl EdrEvent {
    pub fn new() -> Self {
        Self {
            timestamp_ns: 0,
            pid: 0,
            tgid: 0,
            uid: 0,
            gid: 0,
            comm: [0; 16],
        }
    }
}

// Implémentations uniquement pour le userland (avec std)
#[cfg(not(feature = "ebpf"))]
impl EdrEvent {
    /// Convertit le nom binaire en String lisible
    pub fn comm_as_string(&self) -> std::string::String {
        let end = self.comm.iter().position(|&c| c == 0).unwrap_or(16);
        std::string::String::from_utf8_lossy(&self.comm[..end]).to_string()
    }

    /// Formatage timestamp lisible
    pub fn timestamp_as_string(&self) -> std::string::String {
        std::format!("{} ns", self.timestamp_ns)
    }
}

#[cfg(not(feature = "ebpf"))]
impl core::fmt::Debug for EdrEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EdrEvent")
            .field("timestamp_ns", &self.timestamp_ns)
            .field("pid", &self.pid)
            .field("tgid", &self.tgid)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("comm", &self.comm_as_string())
            .finish()
    }
}