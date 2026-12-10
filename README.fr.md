![Logo Uphir](assets/logofull.png)
![Typographie Uphir](assets/typo.png)

# Sonde EDR Uphir

Surveillance en temps réel de l'exécution des processus Linux avec Rust, Aya,
eBPF et un fallback `/proc`.

[English](README.md) | [Français](README.fr.md)

## État du projet

Uphir est actuellement un prototype fonctionnel, mais pas encore un agent EDR
prêt pour la production.

Le comportement suivant a été validé sous Linux :

- l'objet eBPF est compilé de façon reproductible avec la toolchain verrouillée ;
- les programmes sont chargés dans le noyau et attachés à `sys_enter_execve`
  et `sys_exit_execve` ;
- les événements sont transmis au userspace par une RingBuf ;
- l'ABI v2 exporte en JSON le chemin demandé de l'exécutable, argv, le résultat
  du syscall, le timestamp, le PID, l'UID et le `comm` de 16 octets avant exec ;
- les troncatures et erreurs de lecture de la mémoire utilisateur sont signalées
  explicitement ;
- le mode automatique ne déclare eBPF opérationnel qu'après la préparation de
  l'objet, des deux tracepoints et de la RingBuf ;
- une erreur d'initialisation environnementale déclenche le fallback `/proc`,
  tandis que le mode eBPF explicite retourne une erreur exploitable ;
- des smoke tests root ont capturé des événements ABI v2 valides dans les
  modes `auto` et `ebpf` explicite, avec un arrêt propre.

La capture est volontairement limitée à 16 arguments et 95 octets utiles par
argument. Les indicateurs de troncature rendent toute perte visible. La sonde
actuelle couvre `execve`, mais pas `execveat` ; voir la
[documentation de l'ABI](docs/EVENT_ABI.fr.md).

## Prérequis

- Linux avec support eBPF
- `rustup`
- `bpf-linker 0.11.0`

La nightly Rust compatible et les composants requis sont verrouillés dans
[`rust-toolchain.toml`](rust-toolchain.toml).

Installation du binaire officiel de `bpf-linker` avec `cargo-binstall` :

```bash
cargo install cargo-binstall
cargo binstall bpf-linker@0.11.0
```

## Compilation et exécution

Le programme userspace et l'objet eBPF sont compilés ensemble :

```bash
cargo build
```

Le mode `auto`, utilisé par défaut, tente toute l'initialisation eBPF et ne
bascule vers `/proc` que pour une limite environnementale :

```bash
sudo ./target/debug/execve_probe
# Sans les privilèges requis, la même commande bascule vers /proc.
./target/debug/execve_probe
```

Pour imposer eBPF ou sélectionner directement `/proc` :

```bash
sudo ./target/debug/execve_probe --mode ebpf
./target/debug/execve_probe --mode proc
```

Le dashboard accepte les mêmes modes :

```bash
sudo ./target/debug/execve_probe --dashboard
./target/debug/execve_probe --dashboard --mode proc
```

Le code de sortie `0` indique un fonctionnement normal, y compris un fallback
automatique réussi ; `1` indique une erreur runtime ou un mode eBPF obligatoire
indisponible ; `2` indique des arguments CLI invalides. Voir la
[documentation de sélection du backend](docs/EBPF_FALLBACK.fr.md).

Le chemin de données `/proc` du dashboard n'est pas encore terminé ; voir
[l'issue #9](https://github.com/MrWolfeez/Uphir/issues/9).

## Exemple de sortie

```json
{
  "category": "EBPF_REALTIME",
  "event_type": "execve",
  "metadata": {
    "capture": {
      "capture_flags": 0,
      "captured_args_bytes": 9,
      "captured_args_count": 2
    },
    "event_abi_version": 2,
    "event_size_bytes": 1864
  },
  "process": {
    "args": ["status"],
    "args_truncated": false,
    "capture_error": false,
    "comm_before_exec": "fish",
    "command": "git",
    "errno": null,
    "exec_succeeded": true,
    "executable": "/usr/bin/git",
    "filename_truncated": false,
    "full_command": "git status",
    "pid": 1234,
    "syscall_result": 0,
    "uid": 1000
  },
  "source": "ebpf_kernel"
}
```

## Architecture

```text
              Noyau Linux
                   │
    sys_enter_execve + sys_exit_execve
                   │
         Programmes eBPF Aya
                   │
       ExecveEvent ABI v2 partagée
                   │
                RingBuf
                   │
         Userspace Rust/Tokio
            │             │
       Sortie JSON    Dashboard TUI

Fallback automatique environnemental : polling /proc → JSON normalisé
```

Le build eBPF est exécuté par `aya-build` depuis `execve_probe/build.rs`.
L'objet ELF est copié dans `OUT_DIR`, puis embarqué dans l'exécutable userspace
pendant la compilation. Le fonctionnement runtime ne dépend donc plus d'un
objet externe dans `target/bpfel-unknown-none`.

## Organisation du dépôt

```text
Uphir/
├── execve_probe/       # Loader, collecteurs, JSON et TUI userspace
├── execve_probe-ebpf/  # Programme eBPF noyau
├── shared/             # Types destinés aux deux côtés
├── docs/               # Rapports techniques et documentation
├── Cargo.toml          # Configuration du workspace
└── rust-toolchain.toml # Nightly Rust verrouillée
```

## Validation du développement

```bash
cargo build
cargo test --workspace
```

Le workspace exécute actuellement 14 tests partagés d'ABI/parsing et 17 tests
userspace de politique backend, CLI, JSON et dashboard. La
[CI GitHub Actions](.github/workflows/ci.yml) exécute le formatage, les builds
userspace et eBPF, les tests du workspace, Clippy strict sur les deux cibles,
l'inspection ELF, `cargo audit` et Gitleaks sur les pull requests et les pushes
vers `main`. Dependabot vérifie chaque semaine les dépendances Cargo et GitHub
Actions.

Le linker peut afficher des avertissements `no embedded bitcode` pour des
objets intermédiaires de métadonnées. Ils n'empêchent pas la génération de
l'objet ELF Linux BPF validé.

## Feuille de route

Fondation terminée :

- [ABI d'événement partagée et versionnée
  (#17)](https://github.com/MrWolfeez/Uphir/issues/17)
- [Capture du filename, des arguments et du résultat d'execve
  (#11)](https://github.com/MrWolfeez/Uphir/issues/11)
- [Chargement eBPF robuste et fallback `/proc` automatique
  (#12)](https://github.com/MrWolfeez/Uphir/issues/12)
- [Tests automatisés et CI userspace/eBPF
  (#10)](https://github.com/MrWolfeez/Uphir/issues/10)

Feuille de route d'implémentation restante (suivie dans les issues GitHub) :

1. **P1 — Fallback du dashboard :** [implémenter le flux d'événements `/proc`
   dans le dashboard (#9)](https://github.com/MrWolfeez/Uphir/issues/9).
2. **P1 — Fiabilité des événements :** [ajouter la gestion de la contre-pression
   RingBuf et des métriques de performance exactes
   (#13)](https://github.com/MrWolfeez/Uphir/issues/13).
3. **P1 — Contexte processus :** [enrichir les événements avec le contexte
   d'exécution (#18)](https://github.com/MrWolfeez/Uphir/issues/18).
4. **P1 — Détection :** [construire un filtrage fiable et une classification
   du risque (#19)](https://github.com/MrWolfeez/Uphir/issues/19), après
   l'enrichissement des événements.

Préparation de la publication et maintenance :

- **P2 — Requis avant toute annonce de production :** [déploiement à privilèges
  minimaux et packaging (#20)](https://github.com/MrWolfeez/Uphir/issues/20).
- **P2 — Maintenance :** [réduire la dette technique et compléter la
  documentation (#14)](https://github.com/MrWolfeez/Uphir/issues/14).

Piste de cadrage séparée : un cockpit de développement en lecture seule est
étudié comme application compagnon, en dehors du runtime EDR. Son cahier des
charges initial est dans
[`docs/DEVELOPMENT_COCKPIT.fr.md`](docs/DEVELOPMENT_COCKPIT.fr.md) ; son
implémentation sera traitée séparément.

Voir toutes les [issues Uphir ouvertes](https://github.com/MrWolfeez/Uphir/issues).

## Rapport technique

L'analyse complète de l'échec de build, les changements d'environnement et de
code ainsi que les résultats de validation sont consignés dans
[`docs/CORRECTION_BUILD_EBPF.fr.md`](docs/CORRECTION_BUILD_EBPF.fr.md).

Le contrat d'événement versionné entre le noyau et le userspace est documenté
dans [`docs/EVENT_ABI.fr.md`](docs/EVENT_ABI.fr.md).

La politique de fallback automatique, les étapes d'initialisation, les
catégories d'erreur et les codes de sortie sont documentés dans
[`docs/EBPF_FALLBACK.fr.md`](docs/EBPF_FALLBACK.fr.md).

## Note de sécurité

Ce prototype observe l'exécution des processus et nécessite actuellement root
pour charger son programme eBPF. Examinez le code et l'environnement de
déploiement avant de l'utiliser sur un système sensible. Le déploiement avec
privilèges minimaux est suivi dans
[l'issue #20](https://github.com/MrWolfeez/Uphir/issues/20).

Merci de signaler les vulnérabilités en privé, selon la
[politique de sécurité](SECURITY.md).

## Licence

À l'exception du code eBPF, Uphir est distribué, au choix, sous les termes de
la [licence MIT](LICENSE-MIT) ou de la
[licence Apache 2.0](LICENSE-APACHE).

Le code eBPF contenu dans `execve_probe-ebpf` est distribué, au choix, sous les
termes de la [GNU General Public License version 2](LICENSE-GPL2) ou de la
[licence MIT](LICENSE-MIT). L'objet eBPF généré déclare `Dual MIT/GPL` au noyau
Linux.

Sauf mention explicite contraire, toute contribution soumise intentionnellement
à Uphir est placée sous les mêmes termes que le composant qu'elle modifie, sans
condition supplémentaire.
