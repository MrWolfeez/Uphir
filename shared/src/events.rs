// shared/events.rs - Structures d'événements EDR
// 🚀 Version enrichie Phase 2.2.1 avec arguments complets

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EdrEvent {
    // ✅ Champs existants (compatibilité)
    pub timestamp_ns: u64,  // Timestamp en nanosecondes (bpf_ktime_get_ns)
    pub pid: u32,          // Process ID 
    pub tgid: u32,         // Thread Group ID (PID du processus principal)
    pub uid: u32,          // User ID
    pub gid: u32,          // Group ID  
    pub comm: [u8; 16],    // Nom du binaire (limité à 16 caractères par le kernel)
    
    // 🆕 Phase 2.2.1 - Arguments complets
    pub ppid: u32,              // Parent Process ID
    pub args_count: u32,        // Nombre d'arguments
    pub args_total_len: u32,    // Taille totale des arguments
    pub filename_len: u32,      // Taille du filename
    pub flags: u32,             // Flags (truncated, etc.)
    pub filename: [u8; 256],    // Chemin de l'exécutable complet
    pub args_data: [u8; 1024],  // Arguments concaténés (séparés par \0)
}

// Flags pour le champ flags
pub const EDR_FLAG_ARGS_TRUNCATED: u32 = 1 << 0;   // Arguments tronqués
pub const EDR_FLAG_FILENAME_TRUNCATED: u32 = 1 << 1; // Filename tronqué
pub const EDR_FLAG_FROM_PROC: u32 = 1 << 2;          // Source: /proc (non eBPF)

impl EdrEvent {
    pub fn new() -> Self {
        Self {
            timestamp_ns: 0,
            pid: 0,
            tgid: 0,
            uid: 0,
            gid: 0,
            comm: [0; 16],
            ppid: 0,
            args_count: 0,
            args_total_len: 0,
            filename_len: 0,
            flags: 0,
            filename: [0; 256],
            args_data: [0; 1024],
        }
    }
    
    /// Créer depuis PID (mode /proc fallback)
    pub fn from_pid(pid: u32) -> Self {
        let mut event = Self::new();
        event.pid = pid;
        event.flags |= EDR_FLAG_FROM_PROC;
        
        // TODO: Remplir depuis /proc/PID/*
        // Utiliser les fonctions existantes de utils/proc_fs.rs
        
        event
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
    
    /// 🆕 Extraire le filename complet
    pub fn filename_as_string(&self) -> std::string::String {
        let len = std::cmp::min(self.filename_len as usize, 255);
        if len == 0 {
            return "unknown".to_string();
        }
        std::string::String::from_utf8_lossy(&self.filename[..len]).to_string()
    }
    
    /// 🆕 Parser les arguments depuis args_data
    pub fn args_as_vec(&self) -> std::vec::Vec<std::string::String> {
        if self.args_count == 0 || self.args_total_len == 0 {
            return std::vec::Vec::new();
        }
        
        let len = std::cmp::min(self.args_total_len as usize, 1024);
        let data = &self.args_data[..len];
        
        let mut args = std::vec::Vec::new();
        let mut start = 0;
        
        for i in 0..len {
            if data[i] == 0 {  // Séparateur \0
                if i > start {
                    let arg = std::string::String::from_utf8_lossy(&data[start..i]).to_string();
                    args.push(arg);
                }
                start = i + 1;
                
                if args.len() >= self.args_count as usize {
                    break;
                }
            }
        }
        
        // Dernier argument si pas de \0 final
        if start < len && args.len() < self.args_count as usize {
            let arg = std::string::String::from_utf8_lossy(&data[start..len]).to_string();
            args.push(arg);
        }
        
        args
    }
    
    /// 🆕 Commande complète reconstituée
    pub fn full_command(&self) -> std::string::String {
        let filename = self.filename_as_string();
        let args = self.args_as_vec();
        
        if args.is_empty() {
            filename
        } else {
            std::format!("{} {}", filename, args.join(" "))
        }
    }
    
    /// 🆕 Vérifier si les arguments sont tronqués
    pub fn is_args_truncated(&self) -> bool {
        (self.flags & EDR_FLAG_ARGS_TRUNCATED) != 0
    }
    
    /// 🆕 Vérifier si source est /proc
    pub fn is_from_proc(&self) -> bool {
        (self.flags & EDR_FLAG_FROM_PROC) != 0
    }
    
    /// 🆕 Nom de commande simple (sans path)
    pub fn command_name(&self) -> std::string::String {
        let filename = self.filename_as_string();
        filename.split('/').last().unwrap_or(&filename).to_string()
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
            .field("ppid", &self.ppid)
            .field("comm", &self.comm_as_string())
            .field("filename", &self.filename_as_string())
            .field("args", &self.args_as_vec())
            .field("args_count", &self.args_count)
            .field("is_truncated", &self.is_args_truncated())
            .field("source", &if self.is_from_proc() { "proc" } else { "ebpf" })
            .finish()
    }
}

// 🆕 Implémentation Display pour JSON facile
#[cfg(not(feature = "ebpf"))]
impl core::fmt::Display for EdrEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EdrEvent{{pid={}, cmd=\"{}\", args={:?}}}",
            self.pid,
            self.command_name(),
            self.args_as_vec())
    }
}