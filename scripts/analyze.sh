#!/bin/bash
# =============================================================================
# Script d'analyse des journaux Nginx
# Auteur: Nginx Log Analyzer
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$(dirname "$SCRIPT_DIR")"
RESULTS_DIR="$BASE_DIR/results"

# Couleurs pour l'affichage
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Fichiers statiques et ressources à exclure
STATIC_PATTERN='\.(css|js|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot|map|txt|xml)(\?|$)'

# =============================================================================
# Fonction: Afficher l'aide
# =============================================================================
usage() {
    echo -e "${CYAN}Usage: $0 [OPTIONS] <log_file>${NC}"
    echo ""
    echo "Options:"
    echo "  -t TASK       Tâche à effectuer:"
    echo "                  top5_ip    : Top 5 IPs depuis une date"
    echo "                  ip_10plus  : IPs avec 10+ accès dans une plage de dates"
    echo "                  top10_req  : Top 10 requêtes (hors statiques)"
    echo "                  404_urls   : URLs avec statut 404"
    echo "                  all        : Toutes les analyses"
    echo "  -d DATE       Date de début (format: DD/Mon/YYYY)"
    echo "  -e DATE_END   Date de fin (format: DD/Mon/YYYY)"
    echo "  -o OUTPUT     Fichier de sortie (optionnel)"
    echo "  -h            Afficher cette aide"
    echo ""
    echo "Exemples:"
    echo "  $0 -t top5_ip -d '01/Jan/2024' access.log"
    echo "  $0 -t ip_10plus -d '01/Jan/2024' -e '30/Jun/2024' access.log"
    echo "  $0 -t all access.log"
}

# =============================================================================
# Fonction: Convertir date Nginx en timestamp
# =============================================================================
nginx_date_to_timestamp() {
    local date_str="$1"
    # Format: DD/Mon/YYYY
    local day=$(echo "$date_str" | cut -d'/' -f1)
    local month=$(echo "$date_str" | cut -d'/' -f2)
    local year=$(echo "$date_str" | cut -d'/' -f3)
    
    local month_num
    case "$month" in
        Jan) month_num="01" ;; Feb) month_num="02" ;; Mar) month_num="03" ;;
        Apr) month_num="04" ;; May) month_num="05" ;; Jun) month_num="06" ;;
        Jul) month_num="07" ;; Aug) month_num="08" ;; Sep) month_num="09" ;;
        Oct) month_num="10" ;; Nov) month_num="11" ;; Dec) month_num="12" ;;
    esac
    
    date -d "${year}-${month_num}-${day}" +%s 2>/dev/null || \
    date -j -f "%Y-%m-%d" "${year}-${month_num}-${day}" +%s 2>/dev/null
}

# =============================================================================
# Fonction: Filtrer les lignes par date
# =============================================================================
filter_by_date() {
    local log_file="$1"
    local start_date="$2"
    local end_date="$3"
    
    if [ -z "$start_date" ] && [ -z "$end_date" ]; then
        cat "$log_file"
        return
    fi
    
    local months_map="Jan=01,Feb=02,Mar=03,Apr=04,May=05,Jun=06,Jul=07,Aug=08,Sep=09,Oct=10,Nov=11,Dec=12"
    
    python3 -c "
import sys
from datetime import datetime

log_file = sys.argv[1]
start_str = sys.argv[2] if sys.argv[2] != 'NONE' else None
end_str = sys.argv[3] if sys.argv[3] != 'NONE' else None

months = {'Jan':1,'Feb':2,'Mar':3,'Apr':4,'May':5,'Jun':6,
          'Jul':7,'Aug':8,'Sep':9,'Oct':10,'Nov':11,'Dec':12}

def parse_date(s):
    if not s:
        return None
    parts = s.split('/')
    return datetime(int(parts[2]), months[parts[1]], int(parts[0]))

start = parse_date(start_str)
end = parse_date(end_str)

with open(log_file) as f:
    for line in f:
        try:
            date_part = line.split('[')[1].split(']')[0].split(':')[0]
            p = date_part.split('/')
            line_date = datetime(int(p[2]), months[p[1]], int(p[0]))
            if start and line_date < start:
                continue
            if end and line_date > end:
                continue
            print(line, end='')
        except:
            pass
" "$log_file" "${start_date:-NONE}" "${end_date:-NONE}"
}

# =============================================================================
# TÂCHE 1: Top 5 IPs depuis une date spécifique
# =============================================================================
task_top5_ip() {
    local log_file="$1"
    local start_date="$2"
    local output_file="$3"
    
    echo -e "${BLUE}═══════════════════════════════════════════${NC}"
    echo -e "${YELLOW}  TOP 5 ADRESSES IP (depuis: ${start_date:-début})${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════${NC}"
    
    local result
    result=$(filter_by_date "$log_file" "$start_date" "" | \
        awk '{print $1}' | \
        sort | \
        uniq -c | \
        sort -rn | \
        head -5 | \
        awk '{printf "  %-6s accès  →  %s\n", $1, $2}')
    
    echo -e "$result"
    echo ""
    
    if [ -n "$output_file" ]; then
        {
            echo "=== TOP 5 ADRESSES IP (depuis: ${start_date:-début}) ==="
            echo "$result"
            echo ""
        } >> "$output_file"
    fi
}

# =============================================================================
# TÂCHE 2: IPs avec au moins 10 accès dans une plage de dates
# =============================================================================
task_ip_10plus() {
    local log_file="$1"
    local start_date="$2"
    local end_date="$3"
    local output_file="$4"
    
    local range_label="${start_date:-début} → ${end_date:-fin}"
    
    echo -e "${BLUE}═══════════════════════════════════════════${NC}"
    echo -e "${YELLOW}  IPs AVEC 10+ ACCÈS (${range_label})${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════${NC}"
    
    local result
    result=$(filter_by_date "$log_file" "$start_date" "$end_date" | \
        awk '{print $1}' | \
        sort | \
        uniq -c | \
        awk '$1 >= 10 {print $0}' | \
        sort -rn | \
        awk '{printf "  %-6s accès  →  %s\n", $1, $2}')
    
    if [ -z "$result" ]; then
        echo -e "  ${RED}Aucune IP avec 10+ accès trouvée dans cette plage.${NC}"
    else
        echo -e "$result"
    fi
    echo ""
    
    if [ -n "$output_file" ]; then
        {
            echo "=== IPs AVEC 10+ ACCÈS (${range_label}) ==="
            echo "$result"
            echo ""
        } >> "$output_file"
    fi
}

# =============================================================================
# TÂCHE 3: Top 10 requêtes (hors fichiers statiques)
# =============================================================================
task_top10_requests() {
    local log_file="$1"
    local output_file="$2"
    
    echo -e "${BLUE}═══════════════════════════════════════════${NC}"
    echo -e "${YELLOW}  TOP 10 REQUÊTES (hors fichiers statiques)${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════${NC}"
    
    local result
    result=$(grep -oP '"(GET|POST|PUT|DELETE|PATCH|HEAD) \K[^"?]+' "$log_file" | \
        grep -Ev "$STATIC_PATTERN" | \
        sort | \
        uniq -c | \
        sort -rn | \
        head -10 | \
        awk '{printf "  %-6s fois  →  %s\n", $1, $2}')
    
    echo -e "$result"
    echo ""
    
    if [ -n "$output_file" ]; then
        {
            echo "=== TOP 10 REQUÊTES (hors fichiers statiques) ==="
            echo "$result"
            echo ""
        } >> "$output_file"
    fi
}

# =============================================================================
# TÂCHE 4: URLs avec statut 404
# =============================================================================
task_404_urls() {
    local log_file="$1"
    local output_file="$2"
    
    echo -e "${BLUE}═══════════════════════════════════════════${NC}"
    echo -e "${YELLOW}  ADRESSES DE REQUÊTE AVEC STATUT 404${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════${NC}"
    
    local result
    result=$(awk '$9 == "404" {
        match($7, /^[^?]+/, url)
        print url[0]
    }' "$log_file" 2>/dev/null || \
    grep '" 404 ' "$log_file" | \
        awk '{
            split($7, parts, "?")
            print parts[1]
        }' | \
        sort | \
        uniq -c | \
        sort -rn | \
        awk '{printf "  %-6s fois  →  %s\n", $1, $2}')
    
    # Fallback si le premier awk échoue
    if [ -z "$result" ]; then
        result=$(grep '" 404 ' "$log_file" | \
            awk '{for(i=1;i<=NF;i++) if($i~/\" 404 /) print $(i-1)}' | \
            sed 's/HTTP\/[0-9.]*"//' | tr -d '"' | \
            sort | uniq -c | sort -rn | \
            awk '{printf "  %-6s fois  →  %s\n", $1, $2}')
    fi
    
    local count_404
    count_404=$(grep -c '" 404 ' "$log_file" 2>/dev/null || echo "0")
    
    echo -e "  ${RED}Total: $count_404 requêtes 404 trouvées${NC}"
    echo ""
    
    # Afficher les URLs uniques avec leur décompte
    grep '" 404 ' "$log_file" | \
        awk '{
            n = split($0, a, "\"")
            split(a[2], req, " ")
            split(req[2], url, "?")
            print url[1]
        }' | \
        sort | uniq -c | sort -rn | \
        awk '{printf "  %-6s fois  →  %s\n", $1, $2}'
    echo ""
    
    if [ -n "$output_file" ]; then
        {
            echo "=== URLs AVEC STATUT 404 ==="
            echo "Total: $count_404 requêtes 404"
            grep '" 404 ' "$log_file" | \
                awk '{
                    n = split($0, a, "\"")
                    split(a[2], req, " ")
                    split(req[2], url, "?")
                    print url[1]
                }' | \
                sort | uniq -c | sort -rn | \
                awk '{printf "  %-6s fois  →  %s\n", $1, $2}'
            echo ""
        } >> "$output_file"
    fi
}

# =============================================================================
# PROGRAMME PRINCIPAL
# =============================================================================
main() {
    local task=""
    local start_date=""
    local end_date=""
    local output_file=""
    local log_file=""
    
    # Parser les arguments
    while getopts "t:d:e:o:h" opt; do
        case $opt in
            t) task="$OPTARG" ;;
            d) start_date="$OPTARG" ;;
            e) end_date="$OPTARG" ;;
            o) output_file="$OPTARG" ;;
            h) usage; exit 0 ;;
            *) usage; exit 1 ;;
        esac
    done
    shift $((OPTIND-1))
    
    log_file="${1:-}"
    
    if [ -z "$log_file" ]; then
        echo -e "${RED}Erreur: Fichier de log requis.${NC}"
        usage
        exit 1
    fi
    
    if [ ! -f "$log_file" ]; then
        echo -e "${RED}Erreur: Fichier '$log_file' introuvable.${NC}"
        exit 1
    fi
    
    # Initialiser le fichier de sortie
    if [ -n "$output_file" ]; then
        > "$output_file"
        echo "=== ANALYSE NGINX - $(date '+%Y-%m-%d %H:%M:%S') ===" >> "$output_file"
        echo "Fichier: $log_file" >> "$output_file"
        echo "" >> "$output_file"
    fi
    
    echo ""
    echo -e "${CYAN}╔═══════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║     ANALYSEUR DE JOURNAUX NGINX           ║${NC}"
    echo -e "${CYAN}╚═══════════════════════════════════════════╝${NC}"
    echo -e "  Fichier: ${GREEN}$log_file${NC}"
    local total_lines
    total_lines=$(wc -l < "$log_file")
    echo -e "  Entrées: ${GREEN}$total_lines${NC}"
    echo ""
    
    case "${task:-all}" in
        top5_ip)
            task_top5_ip "$log_file" "$start_date" "$output_file"
            ;;
        ip_10plus)
            task_ip_10plus "$log_file" "$start_date" "$end_date" "$output_file"
            ;;
        top10_req)
            task_top10_requests "$log_file" "$output_file"
            ;;
        404_urls)
            task_404_urls "$log_file" "$output_file"
            ;;
        all)
            task_top5_ip "$log_file" "$start_date" "$output_file"
            task_ip_10plus "$log_file" "$start_date" "$end_date" "$output_file"
            task_top10_requests "$log_file" "$output_file"
            task_404_urls "$log_file" "$output_file"
            ;;
        *)
            echo -e "${RED}Tâche inconnue: $task${NC}"
            usage
            exit 1
            ;;
    esac
    
    if [ -n "$output_file" ]; then
        echo -e "${GREEN}Résultats sauvegardés dans: $output_file${NC}"
    fi
}

main "$@"
