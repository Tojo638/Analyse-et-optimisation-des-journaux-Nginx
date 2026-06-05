    #!/usr/bin/env python3
"""
Moteur d'analyse des journaux Nginx
Analyse les journaux d'accès Nginx et extrait des statistiques utiles.
"""

import re
import os
import json
import subprocess
from datetime import datetime, timedelta
from collections import Counter, defaultdict
from pathlib import Path

# Pattern pour parser une ligne de log Nginx
NGINX_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+'          # Adresse IP
    r'\S+\s+\S+\s+'            # identd et utilisateur
    r'\[(?P<date>[^\]]+)\]\s+' # Date
    r'"(?P<method>\S+)\s+'     # Méthode HTTP
    r'(?P<path>\S+)\s+'        # Chemin
    r'\S+"\s+'                 # Protocole
    r'(?P<status>\d+)\s+'      # Code statut
    r'(?P<size>\d+)'           # Taille
)

# Extensions statiques à exclure
STATIC_EXTENSIONS = {
    '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.ico',
    '.svg', '.woff', '.woff2', '.ttf', '.eot', '.map',
    '.txt', '.xml', '.pdf', '.zip', '.gz'
}

STATIC_PATHS = {'/favicon.ico', '/robots.txt', '/sitemap.xml'}

MONTH_MAP = {
    'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5, 'Jun': 6,
    'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12
}

REV_MONTH = {v: k for k, v in MONTH_MAP.items()}


def parse_nginx_date(date_str):
    """Convertit une date Nginx en objet datetime."""
    try:
        # Format: DD/Mon/YYYY:HH:MM:SS +ZZZZ
        parts = date_str.split(':')
        date_part = parts[0]  # DD/Mon/YYYY
        day, month, year = date_part.split('/')
        hour = int(parts[1]) if len(parts) > 1 else 0
        minute = int(parts[2]) if len(parts) > 2 else 0
        second = int(parts[3].split(' ')[0]) if len(parts) > 3 else 0
        return datetime(int(year), MONTH_MAP[month], int(day), hour, minute, second)
    except Exception:
        return None


def parse_user_date(date_str):
    """Parse une date au format DD/Mon/YYYY."""
    try:
        parts = date_str.strip().split('/')
        day = int(parts[0])
        month = MONTH_MAP[parts[1]]
        year = int(parts[2])
        return datetime(year, month, day)
    except Exception:
        return None


def is_static_resource(path):
    """Vérifie si un chemin est une ressource statique."""
    if path in STATIC_PATHS:
        return True
    # Extraire l'extension du chemin (sans les paramètres)
    clean_path = path.split('?')[0]
    ext = os.path.splitext(clean_path)[1].lower()
    return ext in STATIC_EXTENSIONS


def parse_log_file(log_file):
    """Parse le fichier de log et retourne une liste d'entrées."""
    entries = []
    errors = 0
    
    with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            
            match = NGINX_PATTERN.match(line)
            if match:
                data = match.groupdict()
                dt = parse_nginx_date(data['date'])
                entries.append({
                    'ip': data['ip'],
                    'datetime': dt,
                    'method': data['method'],
                    'path': data['path'].split('?')[0],  # Sans query string
                    'status': int(data['status']),
                    'size': int(data['size']),
                    'line': line_num,
                })
            else:
                errors += 1
    
    return entries, errors


def filter_by_date_range(entries, start_date=None, end_date=None):
    """Filtre les entrées par plage de dates."""
    filtered = []
    for entry in entries:
        if entry['datetime'] is None:
            continue
        entry_date = entry['datetime'].replace(hour=0, minute=0, second=0, microsecond=0)
        if start_date and entry_date < start_date:
            continue
        if end_date:
            end_day = end_date.replace(hour=23, minute=59, second=59)
            if entry['datetime'] > end_day:
                continue
        filtered.append(entry)
    return filtered


# =============================================================================
# TÂCHE 1: Top 5 IPs depuis une date spécifique
# =============================================================================
def get_top5_ips(entries, start_date=None):
    """Retourne les 5 IPs avec le plus grand nombre d'accès depuis start_date."""
    filtered = filter_by_date_range(entries, start_date=start_date)
    ip_counter = Counter(e['ip'] for e in filtered)
    return ip_counter.most_common(5)


# =============================================================================
# TÂCHE 2: IPs avec au moins 10 accès dans une plage de dates
# =============================================================================
def get_ips_10plus(entries, start_date=None, end_date=None):
    """Retourne les IPs avec au moins 10 accès dans la plage de dates."""
    filtered = filter_by_date_range(entries, start_date=start_date, end_date=end_date)
    ip_counter = Counter(e['ip'] for e in filtered)
    result = [(ip, count) for ip, count in ip_counter.items() if count >= 10]
    return sorted(result, key=lambda x: x[1], reverse=True)


# =============================================================================
# TÂCHE 3: Top 10 requêtes (hors fichiers statiques)
# =============================================================================
def get_top10_requests(entries):
    """Retourne les 10 requêtes les plus fréquentes (hors ressources statiques)."""
    dynamic_paths = [
        e['path'] for e in entries
        if not is_static_resource(e['path'])
    ]
    path_counter = Counter(dynamic_paths)
    return path_counter.most_common(10)


# =============================================================================
# TÂCHE 4: URLs avec statut 404
# =============================================================================
def get_404_urls(entries):
    """Retourne toutes les URLs qui ont retourné un statut 404."""
    urls_404 = [e['path'] for e in entries if e['status'] == 404]
    url_counter = Counter(urls_404)
    return sorted(url_counter.items(), key=lambda x: x[1], reverse=True)


# =============================================================================
# ANALYSE COMPLÈTE
# =============================================================================
def analyze_log(log_file, start_date_str=None, end_date_str=None):
    """Effectue une analyse complète du fichier de log."""
    results = {
        'file': log_file,
        'analyzed_at': datetime.now().isoformat(),
        'total_entries': 0,
        'parse_errors': 0,
        'date_range_actual': {'start': None, 'end': None},
        'top5_ips': [],
        'ips_10plus': [],
        'top10_requests': [],
        'urls_404': [],
        'stats': {}
    }
    
    # Parser le fichier
    entries, errors = parse_log_file(log_file)
    results['total_entries'] = len(entries)
    results['parse_errors'] = errors
    
    # Calculer la plage de dates réelle
    valid_dates = [e['datetime'] for e in entries if e['datetime']]
    if valid_dates:
        results['date_range_actual']['start'] = min(valid_dates).strftime('%d/%b/%Y')
        results['date_range_actual']['end'] = max(valid_dates).strftime('%d/%b/%Y')
    
    # Convertir les dates utilisateur
    start_date = parse_user_date(start_date_str) if start_date_str else None
    end_date = parse_user_date(end_date_str) if end_date_str else None
    
    # Tâche 1: Top 5 IPs
    results['top5_ips'] = get_top5_ips(entries, start_date)
    
    # Tâche 2: IPs avec 10+ accès
    results['ips_10plus'] = get_ips_10plus(entries, start_date, end_date)
    
    # Tâche 3: Top 10 requêtes
    results['top10_requests'] = get_top10_requests(entries)
    
    # Tâche 4: URLs 404
    results['urls_404'] = get_404_urls(entries)
    
    # Statistiques générales
    status_counter = Counter(e['status'] for e in entries)
    ip_counter = Counter(e['ip'] for e in entries)
    
    results['stats'] = {
        'unique_ips': len(ip_counter),
        'total_404': sum(1 for e in entries if e['status'] == 404),
        'total_200': sum(1 for e in entries if e['status'] == 200),
        'total_5xx': sum(1 for e in entries if 500 <= e['status'] < 600),
        'status_distribution': dict(status_counter.most_common()),
        'avg_response_size': int(sum(e['size'] for e in entries) / len(entries)) if entries else 0,
        'unique_paths': len(set(e['path'] for e in entries)),
    }
    
    return results


def save_results_json(results, output_file):
    """Sauvegarde les résultats en JSON."""
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)


def save_results_text(results, output_file):
    """Sauvegarde les résultats en format texte lisible."""
    lines = []
    lines.append("=" * 60)
    lines.append("RAPPORT D'ANALYSE DES JOURNAUX NGINX")
    lines.append("=" * 60)
    lines.append(f"Fichier analysé : {results['file']}")
    lines.append(f"Date d'analyse  : {results['analyzed_at']}")
    lines.append(f"Total entrées   : {results['total_entries']}")
    lines.append(f"Plage de dates  : {results['date_range_actual']['start']} → {results['date_range_actual']['end']}")
    lines.append("")
    
    # Statistiques générales
    lines.append("── STATISTIQUES GÉNÉRALES ──────────────────────────")
    stats = results['stats']
    lines.append(f"  IPs uniques          : {stats.get('unique_ips', 0)}")
    lines.append(f"  Chemins uniques      : {stats.get('unique_paths', 0)}")
    lines.append(f"  Requêtes 200 OK      : {stats.get('total_200', 0)}")
    lines.append(f"  Requêtes 404         : {stats.get('total_404', 0)}")
    lines.append(f"  Erreurs 5xx          : {stats.get('total_5xx', 0)}")
    lines.append(f"  Taille moy. réponse  : {stats.get('avg_response_size', 0):,} octets")
    lines.append("")
    
    # Top 5 IPs
    lines.append("── TOP 5 ADRESSES IP ───────────────────────────────")
    for i, (ip, count) in enumerate(results['top5_ips'], 1):
        lines.append(f"  {i}. {count:>6} accès  →  {ip}")
    lines.append("")
    
    # IPs 10+
    lines.append("── IPs AVEC 10+ ACCÈS ──────────────────────────────")
    if results['ips_10plus']:
        for ip, count in results['ips_10plus']:
            lines.append(f"  {count:>6} accès  →  {ip}")
    else:
        lines.append("  Aucune IP avec 10+ accès trouvée.")
    lines.append("")
    
    # Top 10 requêtes
    lines.append("── TOP 10 REQUÊTES (hors statiques) ────────────────")
    for i, (path, count) in enumerate(results['top10_requests'], 1):
        lines.append(f"  {i:2}. {count:>5} fois  →  {path}")
    lines.append("")
    
    # URLs 404
    lines.append("── URLs AVEC STATUT 404 ─────────────────────────────")
    if results['urls_404']:
        for path, count in results['urls_404']:
            lines.append(f"  {count:>5} fois  →  {path}")
    else:
        lines.append("  Aucune URL 404 trouvée.")
    lines.append("")
    lines.append("=" * 60)
    
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))


def run_bash_analysis(log_file, task, start_date=None, end_date=None):
    """Exécute le script bash et retourne la sortie."""
    script_dir = Path(__file__).parent / 'scripts'
    script_path = script_dir / 'analyze.sh'
    
    if not script_path.exists():
        return "Script bash introuvable."
    
    cmd = ['bash', str(script_path), '-t', task]
    if start_date:
        cmd.extend(['-d', start_date])
    if end_date:
        cmd.extend(['-e', end_date])
    cmd.append(log_file)
    
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=30
        )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return "Timeout: L'analyse a pris trop de temps."
    except Exception as e:
        return f"Erreur lors de l'exécution du script: {e}"


if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1:
        log_file = sys.argv[1]
        start = sys.argv[2] if len(sys.argv) > 2 else None
        end = sys.argv[3] if len(sys.argv) > 3 else None
        
        results = analyze_log(log_file, start, end)
        save_results_text(results, '/tmp/nginx_report.txt')
        print("Analyse terminée. Rapport: /tmp/nginx_report.txt")
