# Chargement eBPF robuste et fallback `/proc`

Ce document décrit l'implémentation de
[l'issue #12](https://github.com/MrWolfeez/Uphir/issues/12). La sélection du
backend ne repose plus sur l'hypothèse « UID 0 = eBPF disponible » : le mode
automatique tente réellement toute l'initialisation avant d'annoncer le backend
actif.

## Modes CLI

```bash
# Auto : tentative eBPF complète, puis fallback environnemental si nécessaire
./target/debug/execve_probe
./target/debug/execve_probe --mode auto

# eBPF strict : aucune dégradation silencieuse
sudo ./target/debug/execve_probe --mode ebpf

# /proc explicite : aucune tentative eBPF
./target/debug/execve_probe --mode proc

# Les mêmes modes sont disponibles avec le dashboard
./target/debug/execve_probe --dashboard --mode auto
```

| Mode | Initialisation réussie | Erreur `Environment` | Erreur `Bug` |
|---|---|---|---|
| `auto` | eBPF | fallback `/proc` | arrêt avec code 1 |
| `ebpf` | eBPF | arrêt avec code 1 | arrêt avec code 1 |
| `proc` | non tentée | sans objet | sans objet |

## Initialisation atomique

`init_ebpf()` doit terminer toutes les étapes suivantes avant que le programme
affiche que le backend est opérationnel :

1. analyser l'objet eBPF embarqué et créer ses maps ;
2. trouver, typer, charger et attacher `execve_probe` à
   `sys_enter_execve` ;
3. trouver, typer, charger et attacher `execve_exit` à
   `sys_exit_execve` ;
4. extraire la map `EVENTS` et l'ouvrir comme RingBuf.

Chaque erreur contient l'étape exacte, sa catégorie et la chaîne de causes Aya
jusqu'à l'erreur système. Le message « backend eBPF opérationnel » est donc une
preuve de réussite de toute la séquence, et non une déduction fondée sur l'UID.

Le runtime retourné possède la RingBuf et conserve l'objet `Ebpf`. Aya garde
les links attachés dans les programmes et les détache avec leur implémentation
`Drop`. Une initialisation partielle est donc nettoyée par RAII ; aucun chemin
de nettoyage manuel n'est nécessaire.

## Catégories d'erreur

Le fallback automatique est limité aux erreurs `Environment` :

- permissions ou capabilities insuffisantes ;
- syscall BPF refusé par le noyau ;
- création ou ouverture d'une map refusée ;
- programme rejeté par le verifier ;
- tracepoint indisponible ;
- chargement BTF refusé par l'environnement.

Les erreurs `Bug` arrêtent le programme, même en mode `auto`, afin de ne pas
masquer un binaire ou un objet eBPF incohérent :

- programme embarqué absent ou de mauvais type ;
- map `EVENTS` absente ou de mauvais type ;
- objet, BTF ou relocation mal formé ;
- état interne impossible dans la politique de décision ;
- erreur inconnue ne correspondant pas à une limite environnementale connue.

L'EUID n'intervient pas dans la décision. Il sert uniquement à ajouter une
indication sur root ou les capabilities BPF/PERFMON lorsqu'une erreur
environnementale survient.

## Codes de sortie

| Code | Signification |
|---:|---|
| `0` | fonctionnement normal, y compris fallback automatique réussi |
| `1` | erreur runtime, erreur interne ou eBPF explicite indisponible |
| `2` | arguments CLI invalides |

## Flux d'événements `/proc` du dashboard

Le dashboard reçoit le backend déjà sélectionné et ne répète pas
l'initialisation. En mode `/proc`, un producteur effectue un polling toutes
les 500 ms et envoie des événements normalisés `process_observed` par le même
canal dashboard que celui d'eBPF. L'en-tête avertit que ces observations sont
approximatives : un processus peut démarrer et terminer entre deux scans, et
`/proc` ne fournit ni l'instant exact ni le résultat de l'appel `execve`. La
fermeture du dashboard demande l'arrêt propre du producteur. Voir
[l'issue #9](https://github.com/MrWolfeez/Uphir/issues/9).

## Validation

Contrôles automatisés exécutés :

- `cargo test --workspace` : 15 tests userspace et 14 tests ABI réussis ;
- `cargo build` : userspace et objet eBPF compilés ;
- Clippy strict réussi pour l'ABI `no_std` et la cible eBPF ;
- Clippy userspace vérifié en neutralisant les familles de lints historiques
  déjà suivies dans #14.

Scénarios sans privilèges validés :

- `--mode auto` tente réellement eBPF, classe l'erreur `EPERM` de création de
  map en `Environment`, puis active `/proc` ;
- `--mode ebpf` retourne le code 1 avec l'étape et la cause système ;
- `--mode proc` n'essaie pas de charger eBPF ;
- une valeur de mode invalide retourne le code 2 ;
- `--help` retourne le code 0 et documente les trois modes.

Le smoke test root en mode eBPF explicite a réussi sur la machine hôte :

- l'initialisation complète a précédé le message « backend opérationnel » ;
- `sys_enter_execve`, `sys_exit_execve` et `EVENTS` étaient prêts ;
- `/bin/echo uphir-smoke-ebpf` et `/usr/bin/true` ont été capturés avec l'ABI
  v2, `syscall_result: 0` et `capture_flags: 0` ;
- 23 événements ont été reçus en 7,8 secondes ;
- l'arrêt avec `Ctrl-C` était propre.

Le smoke test root du mode automatique a également réussi :

- `--mode auto` a terminé toute l'initialisation et sélectionné eBPF ;
- aucun message de fallback `/proc` n'a été émis ;
- des événements ABI v2 cohérents ont été reçus avec `capture_flags: 0` ;
- 19 événements ont été capturés en 3,6 secondes ;
- l'arrêt avec `Ctrl-C` était propre.

Les deux chemins root, le fallback non-root et les codes de sortie CLI sont
donc validés pour la clôture de l'issue #12.
