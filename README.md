<p align="center">
  <img src="https://media1.giphy.com/media/v1.Y2lkPTc5MGI3NjExdmd5eHB5azMwMDZpNWQ2b21nMHhyOWY0emNlMGs2em1memgweGFoayZlcD12MV9pbnRlcm5hbF9naWZfYnlfaWQmY3Q9cw/Xb7PgvaatFKe5U5f6M/giphy.gif" alt="Exploding brain">
</p>

# 🚀 EDR Probe - Détecteur eBPF Temps Réel

**Système de surveillance d'exécution de processus avec eBPF kernel + fallback intelligent**

## 🎯 Vue d'ensemble

EDR hybride capturant les événements `execve` en temps réel via eBPF ou /proc selon les capacités système.

### Architecture
```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Kernel eBPF   │───▶│  Mode Hybride    │───▶│   JSON Output   │
│ sys_enter_execve│    │   Intelligent    │    │   Enterprise    │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         │                       │                       │
    RingBuf 32B            Détection Auto           Métadonnées
         │                       │                       │
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Fallback      │    │   ProcessMonitor │    │    Events       │
│   /proc/cmdline │    │   Arguments      │    │   cpuUsage.sh   │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

## ⚡ Demo Rapide

```bash
# 1. Build
cargo build
cd execve_probe-ebpf && cargo build --target bpfel-unknown-none

# 2. Run (auto-détection eBPF vs /proc)
sudo ./target/debug/execve_probe

# 3. Output temps réel
{"timestamp":"2025-07-15T21:02:48Z","event_type":"execve","source":"ebpf_kernel","process":{"pid":1789806,"command":"code"}}
```

<h2>🏗️ Stack Technique</h2>

<table>
<tr>
<td>

<!-- Tableau Markdown ici -->
<table>
  <tr>
    <th>Layer</th><th>Tech</th><th>Rôle</th>
  </tr>
  <tr>
    <td><strong>Kernel</strong></td><td>eBPF + Aya</td><td>Tracepoint sys_enter_execve</td>
  </tr>
  <tr>
    <td><strong>User</strong></td><td>Rust + Tokio</td><td>Mode hybride + JSON</td>
  </tr>
  <tr>
    <td><strong>Comm</strong></td><td>RingBuf</td><td>Kernel→User 0-copy</td>
  </tr>
  <tr>
    <td><strong>Fallback</strong></td><td>/proc parsing</td><td>Arguments complets</td>
  </tr>
</table>

</td>
<td style="vertical-align: top; padding-left: 20px;">
  <img src="https://media1.giphy.com/media/v1.Y2lkPTc5MGI3NjExdjY3anJuZ2trZ3V0bzhrMzA1djlwZGxyZGZja2ZpMGg1N2szY2V0diZlcD12MV9pbnRlcm5hbF9naWZfYnlfaWQmY3Q9cw/WsFqtCmUcKWwAA7DUq/giphy.gif" alt="GIF" width="220" />
</td>
</tr>
</table>



## 📊 Fonctionnalités Clés

- **🎯 Mode eBPF** : Capture kernel nanoseconde
- **📊 Mode /proc** : Fallback avec args complets  
- **🧠 Auto-détection** : Root + capabilities
- **📈 JSON unifié** : Format enterprise
- **⚡ Performance** : 10-50 events/sec

## 🔧 Architecture Code

```rust
// Détection intelligente
match detect_best_mode() {
    EBpf => run_ebpf_mode(),    // RingBuf temps réel
    ProcFs => run_proc_mode(),  // Polling /proc
}

// eBPF SimpleEvent (32 bytes)
struct SimpleEvent {
    timestamp_ns: u64,
    pid: u32, uid: u32,
    comm: [u8; 16],
}
```

## 🎯 Résultats

**Capture réussie :**
- ✅ `cpuUsage.sh`, `code`, `sh` détectés
- ✅ 54 events en 6.3s (mode eBPF)
- ✅ JSON enterprise avec métadonnées
- ✅ Fallback gracieux /proc→eBPF

**Performance :**
- Latence : <1ms (eBPF) vs 500ms (proc)
- Memory : 32B/event (stack-friendly)
- CPU : Minimal overhead

## 🏆 Niveau Atteint

**EDR Enterprise avec :**
- Architecture kernel/userspace complète
- eBPF Rust + Aya framework maîtrisé  
- Mode hybride intelligent production-ready
- Output JSON structuré + métadonnées

---
**⚡ Surveillance système temps réel - eBPF + Rust + Intelligence hybride ⚡**

![Logo du projet](assets/logofull.png)
![Logo du projet](assets/typo.png)
