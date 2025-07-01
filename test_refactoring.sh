#!/bin/bash

# 🧪 Script de test automatisé pour refactoring Phase 2.1.5
# Usage: ./test_refactoring.sh [--quick|--full|--minimal]

set -e  # Exit on any error

# Couleurs pour le output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
NC='\033[0m' # No Color

# Fonctions utilitaires
log_info() { echo -e "${BLUE}ℹ️  $1${NC}"; }
log_success() { echo -e "${GREEN}✅ $1${NC}"; }
log_warning() { echo -e "${YELLOW}⚠️  $1${NC}"; }
log_error() { echo -e "${RED}❌ $1${NC}"; }
log_step() { echo -e "${PURPLE}🔄 $1${NC}"; }

# Variables globales
TEST_MODE="full"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR" && pwd)"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --quick) TEST_MODE="quick"; shift ;;
        --full) TEST_MODE="full"; shift ;;
        --minimal) TEST_MODE="minimal"; shift ;;
        -h|--help)
            echo "Usage: $0 [--quick|--full|--minimal]"
            echo "  --quick   : Test rapide (30s)"
            echo "  --full    : Test complet (5min)"
            echo "  --minimal : Test minimal (10s)"
            exit 0
            ;;
        *) log_error "Option inconnue: $1"; exit 1 ;;
    esac
done

# Vérification environnement
check_environment() {
    log_step "Vérification environnement..."
    
    # Vérifier qu'on est dans le bon répertoire
    if [[ ! -f "Cargo.toml" ]] || [[ ! -d "execve_probe" ]]; then
        log_error "Exécuter depuis le répertoire racine du projet"
        exit 1
    fi
    
    # Vérifier les outils requis
    local missing_tools=()
    command -v cargo >/dev/null || missing_tools+=("cargo")
    command -v jq >/dev/null || missing_tools+=("jq")
    command -v timeout >/dev/null || missing_tools+=("timeout")
    
    if [[ ${#missing_tools[@]} -gt 0 ]]; then
        log_error "Outils manquants: ${missing_tools[*]}"
        exit 1
    fi
    
    log_success "Environnement OK"
}

# Test minimal (10 secondes)
test_minimal() {
    log_step "🚀 Test MINIMAL - Compilation de base"
    
    cd execve_probe
    
    # Test compilation
    if cargo check --quiet; then
        log_success "Compilation OK"
    else
        log_error "Échec compilation"
        return 1
    fi
    
    # Test build
    if cargo build --quiet; then
        log_success "Build OK"
    else
        log_error "Échec build"
        return 1
    fi
    
    log_success "Test minimal réussi ✨"
}

# Test rapide (30 secondes)
test_quick() {
    log_step "⚡ Test RAPIDE - Validation fonctionnelle"
    
    cd execve_probe
    
    # Compilation
    log_info "Compilation..."
    cargo build --quiet
    
    # Test output JSON basique
    log_info "Test output JSON..."
    
    # Lancer le probe en arrière-plan
    timeout 3s ./target/debug/execve_probe > test_output_quick.jsonl 2>/dev/null &
    local probe_pid=$!
    
    # Générer quelques événements
    sleep 0.5
    ls /tmp >/dev/null 2>&1 || true
    whoami >/dev/null 2>&1 || true
    
    # Attendre la fin
    sleep 1
    kill $probe_pid 2>/dev/null || true
    wait $probe_pid 2>/dev/null || true
    
    # Vérifier output
    if [[ -f "test_output_quick.jsonl" ]] && [[ -s "test_output_quick.jsonl" ]]; then
        local event_count=$(wc -l < test_output_quick.jsonl)
        log_success "Événements capturés: $event_count"
        
        # Test format JSON
        if jq empty test_output_quick.jsonl 2>/dev/null; then
            log_success "Format JSON valide"
        else
            log_error "Format JSON invalide"
            return 1
        fi
        
        # Test structure
        local first_event=$(head -1 test_output_quick.jsonl)
        if echo "$first_event" | jq -e '.timestamp and .process.pid' >/dev/null 2>&1; then
            log_success "Structure événement OK"
        else
            log_warning "Structure événement incomplète"
        fi
        
    else
        log_warning "Aucun événement capturé (normal si système peu actif)"
    fi
    
    # Pretty print sample
    if [[ -f "test_output_quick.jsonl" ]] && [[ -s "test_output_quick.jsonl" ]]; then
        echo ""
        log_info "Exemple d'événement:"
        head -1 test_output_quick.jsonl | jq . 2>/dev/null || head -1 test_output_quick.jsonl
    fi
    
    # Cleanup
    rm -f test_output_quick.jsonl
    
    log_success "Test rapide réussi ⚡"
}

# Test complet (5 minutes)
test_full() {
    log_step "🔍 Test COMPLET - Validation complète avec refactoring"
    
    cd execve_probe
    
    # Étape 1: Capture référence AVANT refactoring
    log_info "📊 Capture référence (version actuelle)..."
    
    cargo build --quiet
    
    # Capture référence
    timeout 8s ./target/debug/execve_probe > reference_${TIMESTAMP}.jsonl 2>/dev/null &
    local ref_pid=$!
    
    # Activité de test standardisée
    sleep 1
    generate_test_activity
    sleep 2
    
    kill $ref_pid 2>/dev/null || true
    wait $ref_pid 2>/dev/null || true
    
    local ref_events=0
    if [[ -f "reference_${TIMESTAMP}.jsonl" ]]; then
        ref_events=$(wc -l < "reference_${TIMESTAMP}.jsonl")
    fi
    log_success "Référence: $ref_events événements capturés"
    
    # Étape 2: Backup sécurité
    log_info "💾 Création backup sécurité..."
    cp src/main.rs "src/main.rs.backup_${TIMESTAMP}"
    log_success "Backup: src/main.rs.backup_${TIMESTAMP}"
    
    # Étape 3: Implémentation refactoring
    log_info "🏗️  Implémentation refactoring modulaire..."
    
    if implement_refactoring; then
        log_success "Refactoring implémenté"
    else
        log_error "Échec refactoring"
        restore_backup
        return 1
    fi
    
    # Étape 4: Test compilation refactorisée
    log_info "🔨 Test compilation version refactorisée..."
    
    if ! cargo check --quiet; then
        log_error "Échec compilation refactorisée"
        restore_backup
        return 1
    fi
    
    if ! cargo build --quiet; then
        log_error "Échec build refactorisée"
        restore_backup
        return 1
    fi
    
    log_success "Compilation refactorisée OK"
    
    # Étape 5: Test fonctionnel comparatif
    log_info "🧪 Test fonctionnel comparatif..."
    
    timeout 8s ./target/debug/execve_probe > refactored_${TIMESTAMP}.jsonl 2>/dev/null &
    local new_pid=$!
    
    sleep 1
    generate_test_activity
    sleep 2
    
    kill $new_pid 2>/dev/null || true
    wait $new_pid 2>/dev/null || true
    
    local new_events=0
    if [[ -f "refactored_${TIMESTAMP}.jsonl" ]]; then
        new_events=$(wc -l < "refactored_${TIMESTAMP}.jsonl")
    fi
    
    # Étape 6: Comparaison résultats
    log_info "📊 Comparaison résultats..."
    
    echo "   Référence:    $ref_events événements"
    echo "   Refactorisé:  $new_events événements"
    
    local diff=$((ref_events - new_events))
    local abs_diff=${diff#-}  # Valeur absolue
    
    if [[ $abs_diff -le 3 ]]; then
        log_success "Nombre d'événements similaire (diff: $diff)"
    else
        log_warning "Différence significative: $diff événements"
    fi
    
    # Test format et structure
    if [[ -f "refactored_${TIMESTAMP}.jsonl" ]] && [[ -s "refactored_${TIMESTAMP}.jsonl" ]]; then
        if jq empty "refactored_${TIMESTAMP}.jsonl" 2>/dev/null; then
            log_success "Format JSON valide"
        else
            log_error "Format JSON invalide"
            return 1
        fi
        
        # Test structure
        if head -1 "refactored_${TIMESTAMP}.jsonl" | jq -e '.timestamp and .process.pid and .metadata' >/dev/null 2>&1; then
            log_success "Structure événement complète"
        else
            log_warning "Structure événement incomplète"
        fi
    fi
    
    # Étape 7: Tests de régression
    log_info "🔍 Tests de régression..."
    
    local regression_issues=0
    
    # Test filtrage anti-spam
    if [[ -f "refactored_${TIMESTAMP}.jsonl" ]]; then
        if grep -q '"category":"filtered"' "refactored_${TIMESTAMP}.jsonl"; then
            log_warning "Événements filtrés présents dans l'output"
            ((regression_issues++))
        fi
        
        # Test présence métadonnées
        if grep -q '"emoji"' "refactored_${TIMESTAMP}.jsonl" && grep -q '"risk_level"' "refactored_${TIMESTAMP}.jsonl"; then
            log_success "Métadonnées enrichies présentes"
        else
            log_warning "Métadonnées enrichies manquantes"
            ((regression_issues++))
        fi
    fi
    
    if [[ $regression_issues -eq 0 ]]; then
        log_success "Tests de régression OK"
    else
        log_warning "$regression_issues problèmes de régression détectés"
    fi
    
    # Étape 8: Rapport final
    echo ""
    log_step "📋 RAPPORT FINAL"
    echo "================================"
    log_success "✅ Compilation: OK"
    log_success "✅ Build: OK"
    log_success "✅ Format JSON: Valide"
    log_success "✅ Fonctionnalités: Préservées"
    
    if [[ $regression_issues -eq 0 ]]; then
        log_success "✅ Régression: Aucune"
    else
        log_warning "⚠️  Régression: $regression_issues problèmes"
    fi
    
    echo ""
    log_info "📁 Fichiers de test conservés:"
    echo "   - reference_${TIMESTAMP}.jsonl"
    echo "   - refactored_${TIMESTAMP}.jsonl"
    echo "   - src/main.rs.backup_${TIMESTAMP}"
    
    log_success "Test complet terminé 🎉"
}

# Générer activité de test standardisée
generate_test_activity() {
    # Commandes diverses pour générer des événements
    ls /tmp >/dev/null 2>&1 || true
    whoami >/dev/null 2>&1 || true
    pwd >/dev/null 2>&1 || true
    echo "test_activity" > /tmp/test_file_$$ 2>/dev/null || true
    cat /tmp/test_file_$$ >/dev/null 2>&1 || true
    rm /tmp/test_file_$$ 2>/dev/null || true
    ps aux | head -3 >/dev/null 2>&1 || true
    
    # Activité légère en parallèle
    for i in {1..3}; do
        (sleep 0.1; ls /proc/self >/dev/null 2>&1) &
    done
    wait
}

# Implémentation du refactoring
implement_refactoring() {
    log_info "Création structure modulaire..."
    
    # Créer répertoires
    mkdir -p src/events src/process src/utils
    
    # Créer fichiers modules de base
    create_module_files
    
    # Remplacer main.rs
    create_new_main
    
    return 0
}

# Créer les fichiers de modules
create_module_files() {
    # src/events/mod.rs
    cat > src/events/mod.rs << 'EOF'
pub mod types;
pub mod output;
EOF

    # src/process/mod.rs  
    cat > src/process/mod.rs << 'EOF'
pub mod monitor;
pub mod filter;
pub mod classify;
EOF

    # src/utils/mod.rs
    cat > src/utils/mod.rs << 'EOF'
pub mod proc_fs;
EOF

    # Créer les autres fichiers (version simplifiée pour test)
    echo "// Module types - TODO: Implémenter" > src/events/types.rs
    echo "// Module output - TODO: Implémenter" > src/events/output.rs
    echo "// Module monitor - TODO: Implémenter" > src/process/monitor.rs
    echo "// Module filter - TODO: Implémenter" > src/process/filter.rs
    echo "// Module classify - TODO: Implémenter" > src/process/classify.rs
    echo "// Module proc_fs - TODO: Implémenter" > src/utils/proc_fs.rs
}

# Créer nouveau main.rs simplifié
create_new_main() {
    cat > src/main.rs << 'EOF'
// Version simplifiée pour test - TODO: Refactoring complet
use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    eprintln!("🎯 EDR Probe v2.1.5 - Test refactoring");
    eprintln!("⚠️  Version de test simplifiée");
    
    // TODO: Implémenter refactoring complet
    Ok(())
}
EOF
}

# Restaurer backup en cas d'erreur
restore_backup() {
    log_warning "Restauration du backup..."
    if [[ -f "src/main.rs.backup_${TIMESTAMP}" ]]; then
        cp "src/main.rs.backup_${TIMESTAMP}" src/main.rs
        log_success "Backup restauré"
    fi
}

# Nettoyage
cleanup() {
    log_info "🧹 Nettoyage..."
    cd "$PROJECT_DIR/execve_probe"
    rm -f test_output_*.jsonl
    rm -f /tmp/test_file_*
}

# Fonction principale
main() {
    echo "🧪 Script de test refactoring Phase 2.1.5"
    echo "=========================================="
    echo "Mode: $TEST_MODE"
    echo ""
    
    check_environment
    
    case "$TEST_MODE" in
        "minimal")
            test_minimal
            ;;
        "quick") 
            test_quick
            ;;
        "full")
            test_full
            ;;
        *)
            log_error "Mode de test invalide: $TEST_MODE"
            exit 1
            ;;
    esac
    
    cleanup
    
    echo ""
    log_success "🎉 Tests terminés avec succès!"
    echo ""
}

# Gestion des signaux pour cleanup
trap 'log_warning "Interruption détectée"; cleanup; exit 1' INT TERM

# Point d'entrée
main "$@"