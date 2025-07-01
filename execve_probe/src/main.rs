use anyhow::Result;

mod events;
mod process;
mod utils;

use process::monitor::ProcessMonitor;

#[tokio::main]
async fn main() -> Result<()> {
    eprintln!("🎯 EDR Probe v2.2.1 - Arguments complets (Test Mode)");
    eprintln!("🚀 Nouvelle fonctionnalité : Parsing complet des arguments");
    eprintln!("⚠️  Mode test - eBPF temporairement désactivé");
    eprintln!("");
    
    eprintln!("💡 Exemples de ce qui sera capturé :");
    eprintln!("   - git commit -m \"message\" → args: [\"commit\", \"-m\", \"message\"]");
    eprintln!("   - curl -X POST https://api.com → args: [\"-X\", \"POST\", \"https://api.com\"]");
    eprintln!("   - docker run --name test ubuntu → args: [\"run\", \"--name\", \"test\", \"ubuntu\"]");
    eprintln!("");

    let mut monitor = ProcessMonitor::new();
    
    eprintln!("🧪 Monitoring avec arguments complets pendant 10 secondes...");
    eprintln!("💡 Générez des commandes complexes (git, docker, curl, ssh...)");
    
    let start = std::time::Instant::now();
    
    while start.elapsed().as_secs() < 10 {
        monitor.check_new_processes();
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
    }

    monitor.print_final_stats();
    
    eprintln!("");
    eprintln!("🎉 Phase 2.2.1 - Test des arguments complets terminé !");
    eprintln!("📊 Vérifiez que les événements JSON contiennent :");
    eprintln!("   ✅ \"full_command\": commande complète");
    eprintln!("   ✅ \"args\": tableau des arguments");
    eprintln!("   ✅ \"args_truncated\": booléen de troncature");
    
    Ok(())
}
