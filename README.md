# Analyseur de Journaux Nginx

Outil complet d'analyse des journaux d'accès Nginx avec interface graphique Tkinter.

## Structure du projet

```
nginx_analyzer/
├── gui.py           ← Interface graphique Tkinter (point d'entrée principal)
├── analyzer.py      ← Moteur d'analyse Python
├── launch.sh        ← Script de lancement
├── scripts/
│   └── analyze.sh   ← Script d'analyse Bash
├── logs/
│   └── access.log   ← Fichier de log de démonstration
└── results/         ← Dossier pour les exports
```

## Démarrage rapide

### Interface graphique
```bash
python3 gui.py
# ou
bash launch.sh
```

### Ligne de commande (Python)
```bash
python3 analyzer.py logs/access.log "01/Jan/2024" "30/Jun/2024"
```

### Ligne de commande (Bash)
```bash
# Top 5 IPs depuis le 1er janvier 2024
bash scripts/analyze.sh -t top5_ip -d "01/Jan/2024" logs/access.log

# IPs avec 10+ accès dans une plage de dates
bash scripts/analyze.sh -t ip_10plus -d "01/Jan/2024" -e "30/Jun/2024" logs/access.log

# Top 10 requêtes (hors statiques)
bash scripts/analyze.sh -t top10_req logs/access.log

# URLs avec statut 404
bash scripts/analyze.sh -t 404_urls logs/access.log

# Toutes les analyses
bash scripts/analyze.sh -t all logs/access.log
```

## Fonctionnalités

| Tâche | Description |
|-------|-------------|
| Top 5 IPs | Les 5 adresses IP avec le plus grand nombre d'accès depuis une date |
| IPs 10+ | Toutes les IPs ayant accédé au moins 10 fois dans une plage de dates |
| Top 10 Requêtes | Les 10 chemins les plus appelés (fichiers statiques exclus) |
| URLs 404 | Toutes les URLs ayant retourné un statut HTTP 404 |

## Export
- **TXT** : Rapport lisible formaté
- **JSON** : Données structurées pour intégration
