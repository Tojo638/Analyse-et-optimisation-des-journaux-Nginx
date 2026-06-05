#!/usr/bin/env python3
"""
Interface Graphique — Analyseur de Journaux Nginx
Une interface Tkinter moderne et conviviale pour l'analyse des logs Nginx.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import os
import json
import sys
from pathlib import Path
from datetime import datetime, timedelta

# Ajouter le répertoire parent au path Python
BASE_DIR = Path(__file__).parent
sys.path.insert(0, str(BASE_DIR))

from analyzer import (
    analyze_log, save_results_text, save_results_json,
    parse_log_file, get_top5_ips, get_ips_10plus,
    get_top10_requests, get_404_urls, parse_user_date,
    filter_by_date_range
)

# ──────────────────────────────────────────────────────────────────────────────
# PALETTE DE COULEURS & THÈME
# ──────────────────────────────────────────────────────────────────────────────
COLORS = {
    'bg_dark':      '#0D1117',
    'bg_panel':     '#161B22',
    'bg_card':      '#21262D',
    'bg_input':     '#1C2128',
    'border':       '#30363D',
    'border_light': '#3D444D',
    'accent':       '#58A6FF',
    'accent_green': '#3FB950',
    'accent_orange':'#E3B341',
    'accent_red':   '#F85149',
    'accent_purple':'#BC8CFF',
    'text_primary': '#E6EDF3',
    'text_muted':   '#8B949E',
    'text_subtle':  '#484F58',
    'hover':        '#2D333B',
    'selected':     '#1F3548',
    'tab_active':   '#1F6FEB',
    'header_bg':    '#151B23',
}

FONTS = {
    'title':    ('Helvetica', 20, 'bold'),
    'subtitle': ('Helvetica', 13),
    'heading':  ('Helvetica', 12, 'bold'),
    'body':     ('Helvetica', 11),
    'small':    ('Helvetica', 9),
    'mono':     ('Courier', 10),
    'mono_sm':  ('Courier', 9),
    'badge':    ('Helvetica', 9, 'bold'),
}


# ──────────────────────────────────────────────────────────────────────────────
# WIDGETS PERSONNALISÉS
# ──────────────────────────────────────────────────────────────────────────────

class ModernButton(tk.Frame):
    """Bouton moderne avec effets hover."""
    
    def __init__(self, parent, text, command=None, color='accent',
                 icon='', width=None, **kwargs):
        super().__init__(parent, bg=COLORS['bg_panel'], **kwargs)
        
        self.command = command
        self.color = COLORS.get(color, color)
        self.hover_color = self._lighten(self.color)
        
        btn_text = f"{icon}  {text}" if icon else text
        
        self.btn = tk.Label(
            self, text=btn_text,
            bg=self.color, fg='white',
            font=FONTS['body'],
            padx=16, pady=8,
            cursor='hand2',
            relief='flat',
            width=width
        )
        self.btn.pack(fill='both', expand=True)
        
        self.btn.bind('<Enter>', self._on_enter)
        self.btn.bind('<Leave>', self._on_leave)
        self.btn.bind('<Button-1>', self._on_click)
        self.btn.bind('<ButtonRelease-1>', self._on_release)
    
    def _lighten(self, hex_color):
        try:
            r = min(255, int(hex_color[1:3], 16) + 25)
            g = min(255, int(hex_color[3:5], 16) + 25)
            b = min(255, int(hex_color[5:7], 16) + 25)
            return f'#{r:02x}{g:02x}{b:02x}'
        except:
            return hex_color
    
    def _on_enter(self, e):
        self.btn.config(bg=self.hover_color)
    
    def _on_leave(self, e):
        self.btn.config(bg=self.color)
    
    def _on_click(self, e):
        self.btn.config(bg=COLORS['text_subtle'])
    
    def _on_release(self, e):
        self.btn.config(bg=self.hover_color)
        if self.command:
            self.command()


class StatCard(tk.Frame):
    """Carte de statistique."""
    
    def __init__(self, parent, title, value='—', color='accent', **kwargs):
        super().__init__(
            parent, bg=COLORS['bg_card'],
            relief='flat', bd=0, **kwargs
        )
        
        self.config(highlightbackground=COLORS['border'],
                    highlightthickness=1)
        
        # Barre colorée en haut
        accent_bar = tk.Frame(self, bg=COLORS[color], height=3)
        accent_bar.pack(fill='x')
        
        inner = tk.Frame(self, bg=COLORS['bg_card'], padx=14, pady=12)
        inner.pack(fill='both', expand=True)
        
        tk.Label(inner, text=title, font=FONTS['small'],
                 bg=COLORS['bg_card'], fg=COLORS['text_muted']).pack(anchor='w')
        
        self.value_label = tk.Label(
            inner, text=str(value),
            font=('Helvetica', 22, 'bold'),
            bg=COLORS['bg_card'], fg=COLORS[color]
        )
        self.value_label.pack(anchor='w', pady=(4, 0))
    
    def update_value(self, value):
        self.value_label.config(text=str(value))


class ResultTable(tk.Frame):
    """Table de résultats stylisée."""
    
    def __init__(self, parent, columns, **kwargs):
        super().__init__(parent, bg=COLORS['bg_card'], **kwargs)
        self.config(highlightbackground=COLORS['border'], highlightthickness=1)
        
        # Style du Treeview
        style = ttk.Style()
        style.theme_use('clam')
        
        style.configure(
            'Custom.Treeview',
            background=COLORS['bg_card'],
            foreground=COLORS['text_primary'],
            fieldbackground=COLORS['bg_card'],
            borderwidth=0,
            rowheight=32,
            font=FONTS['mono'],
        )
        style.configure(
            'Custom.Treeview.Heading',
            background=COLORS['bg_dark'],
            foreground=COLORS['text_muted'],
            borderwidth=0,
            font=FONTS['badge'],
            relief='flat',
        )
        style.map('Custom.Treeview',
                  background=[('selected', COLORS['selected'])],
                  foreground=[('selected', COLORS['accent'])])
        
        # Scrollbars
        vsb = ttk.Scrollbar(self, orient='vertical')
        hsb = ttk.Scrollbar(self, orient='horizontal')
        
        col_ids = [c[0] for c in columns]
        col_names = {c[0]: c[1] for c in columns}
        col_widths = {c[0]: c[2] if len(c) > 2 else 150 for c in columns}
        
        self.tree = ttk.Treeview(
            self, columns=col_ids, show='headings',
            style='Custom.Treeview',
            yscrollcommand=vsb.set,
            xscrollcommand=hsb.set,
        )
        
        for col_id in col_ids:
            self.tree.heading(col_id, text=col_names[col_id])
            self.tree.column(col_id, width=col_widths[col_id], minwidth=60)
        
        vsb.config(command=self.tree.yview)
        hsb.config(command=self.tree.xview)
        
        self.tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
    
    def clear(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
    
    def insert_row(self, values, tags=()):
        self.tree.insert('', 'end', values=values, tags=tags)
    
    def tag_configure(self, tag, **kwargs):
        self.tree.tag_configure(tag, **kwargs)


# ──────────────────────────────────────────────────────────────────────────────
# APPLICATION PRINCIPALE
# ──────────────────────────────────────────────────────────────────────────────

class NginxAnalyzerApp(tk.Tk):
    
    def __init__(self):
        super().__init__()
        
        self.title("Analyseur de Journaux Nginx")
        self.geometry("1200x820")
        self.minsize(900, 650)
        self.configure(bg=COLORS['bg_dark'])
        
        # Variables d'état
        self.log_file = tk.StringVar()
        self.start_date = tk.StringVar()
        self.end_date = tk.StringVar()
        self.status_text = tk.StringVar(value="Prêt — Sélectionnez un fichier de log pour commencer")
        self.is_analyzing = False
        self.entries = []
        self.results = None
        
        # Pré-remplir les dates (plage par défaut: 6 derniers mois)
        end = datetime.now()
        start = end - timedelta(days=180)
        self.start_date.set(start.strftime('%d/%b/%Y'))
        self.end_date.set(end.strftime('%d/%b/%Y'))
        
        self._build_ui()
        self._apply_style()
        
        # Centrer la fenêtre
        self.update_idletasks()
        x = (self.winfo_screenwidth() - 1200) // 2
        y = (self.winfo_screenheight() - 820) // 2
        self.geometry(f"1200x820+{x}+{y}")
    
    def _apply_style(self):
        """Configurer le style global."""
        style = ttk.Style()
        style.configure('TNotebook', background=COLORS['bg_panel'], borderwidth=0)
        style.configure('TNotebook.Tab',
                        background=COLORS['bg_card'],
                        foreground=COLORS['text_muted'],
                        padding=[16, 8],
                        font=FONTS['body'])
        style.map('TNotebook.Tab',
                  background=[('selected', COLORS['tab_active']),
                               ('active', COLORS['hover'])],
                  foreground=[('selected', 'white'),
                               ('active', COLORS['text_primary'])])
        
        style.configure('TFrame', background=COLORS['bg_panel'])
        style.configure('TProgressbar',
                        troughcolor=COLORS['bg_card'],
                        background=COLORS['accent'],
                        thickness=4)
    
    # ── CONSTRUCTION DE L'UI ────────────────────────────────────────────────
    
    def _build_ui(self):
        """Construire l'interface complète."""
        self._build_header()
        self._build_main_layout()
        self._build_status_bar()
    
    def _build_header(self):
        """En-tête de l'application."""
        header = tk.Frame(self, bg=COLORS['header_bg'], pady=0)
        header.pack(fill='x', side='top')
        
        # Ligne de séparation accent
        tk.Frame(header, bg=COLORS['accent'], height=3).pack(fill='x')
        
        inner = tk.Frame(header, bg=COLORS['header_bg'], padx=24, pady=14)
        inner.pack(fill='x')
        
        # Logo + titre
        left = tk.Frame(inner, bg=COLORS['header_bg'])
        left.pack(side='left', fill='y')
        
        logo = tk.Label(left, text='⊞',
                        font=('Helvetica', 28), bg=COLORS['header_bg'],
                        fg=COLORS['accent'])
        logo.pack(side='left', padx=(0, 12))
        
        title_frame = tk.Frame(left, bg=COLORS['header_bg'])
        title_frame.pack(side='left')
        
        tk.Label(title_frame, text='Nginx Log Analyzer',
                 font=FONTS['title'], bg=COLORS['header_bg'],
                 fg=COLORS['text_primary']).pack(anchor='w')
        tk.Label(title_frame, text='Analyse et extraction d\'informations des journaux d\'accès',
                 font=FONTS['small'], bg=COLORS['header_bg'],
                 fg=COLORS['text_muted']).pack(anchor='w')
        
        # Badge version
        right = tk.Frame(inner, bg=COLORS['header_bg'])
        right.pack(side='right')
        
        badge = tk.Label(right, text=' v1.0 ',
                         font=FONTS['badge'], bg=COLORS['bg_card'],
                         fg=COLORS['accent_purple'],
                         padx=8, pady=3,
                         relief='flat')
        badge.pack()
        badge.config(highlightbackground=COLORS['border'], highlightthickness=1)
    
    def _build_main_layout(self):
        """Layout principal avec panneau gauche + zone principale."""
        main = tk.Frame(self, bg=COLORS['bg_dark'])
        main.pack(fill='both', expand=True, padx=0, pady=0)
        
        # Panneau de configuration (gauche)
        self._build_left_panel(main)
        
        # Zone de résultats (droite)
        self._build_right_panel(main)
    
    def _build_left_panel(self, parent):
        """Panneau de configuration gauche."""
        panel = tk.Frame(parent, bg=COLORS['bg_panel'], width=300)
        panel.pack(side='left', fill='y', padx=0)
        panel.pack_propagate(False)
        
        # Titre du panneau
        tk.Frame(panel, bg=COLORS['border'], height=1).pack(fill='x')
        
        # Scrollable frame
        canvas = tk.Canvas(panel, bg=COLORS['bg_panel'],
                            highlightthickness=0, width=300)
        scrollbar = ttk.Scrollbar(panel, orient='vertical', command=canvas.yview)
        self.scroll_frame = tk.Frame(canvas, bg=COLORS['bg_panel'])
        
        self.scroll_frame.bind('<Configure>',
                               lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
        canvas.create_window((0, 0), window=self.scroll_frame, anchor='nw', width=300)
        canvas.configure(yscrollcommand=scrollbar.set)
        
        canvas.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        
        self._build_file_section(self.scroll_frame)
        self._build_date_section(self.scroll_frame)
        self._build_actions_section(self.scroll_frame)
        self._build_export_section(self.scroll_frame)
    
    def _section_header(self, parent, title, icon=''):
        """En-tête de section."""
        frame = tk.Frame(parent, bg=COLORS['bg_panel'], pady=6)
        frame.pack(fill='x', padx=16, pady=(16, 4))
        
        tk.Label(frame, text=f"{icon} {title}".strip(),
                 font=FONTS['small'], bg=COLORS['bg_panel'],
                 fg=COLORS['text_muted']).pack(side='left')
        
        tk.Frame(frame, bg=COLORS['border'], height=1).pack(
            side='left', fill='x', expand=True, padx=(8, 0), pady=5)
    
    def _build_file_section(self, parent):
        """Section sélection du fichier."""
        self._section_header(parent, 'FICHIER DE LOG', '📄')
        
        frame = tk.Frame(parent, bg=COLORS['bg_panel'], padx=16)
        frame.pack(fill='x')
        
        # Champ de saisie
        entry_frame = tk.Frame(frame, bg=COLORS['bg_input'],
                               highlightbackground=COLORS['border'],
                               highlightthickness=1)
        entry_frame.pack(fill='x', pady=(0, 8))
        
        self.file_entry = tk.Entry(
            entry_frame, textvariable=self.log_file,
            bg=COLORS['bg_input'], fg=COLORS['text_primary'],
            font=FONTS['mono_sm'], insertbackground=COLORS['accent'],
            relief='flat', bd=8
        )
        self.file_entry.pack(fill='x')
        
        # Bouton parcourir
        browse_btn = ModernButton(
            frame, text="Parcourir", icon='🔍',
            command=self._browse_file,
            color='accent'
        )
        browse_btn.pack(fill='x')
        
        # Info fichier
        self.file_info = tk.Label(
            frame, text="",
            font=FONTS['small'], bg=COLORS['bg_panel'],
            fg=COLORS['text_muted'], wraplength=250, justify='left'
        )
        self.file_info.pack(anchor='w', pady=(6, 0))
    
    def _build_date_section(self, parent):
        """Section dates."""
        self._section_header(parent, 'PLAGE DE DATES', '📅')
        
        frame = tk.Frame(parent, bg=COLORS['bg_panel'], padx=16)
        frame.pack(fill='x')
        
        # Aide sur le format
        tk.Label(frame, text="Format: DD/Mon/YYYY  (ex: 01/Jan/2024)",
                 font=FONTS['small'], bg=COLORS['bg_panel'],
                 fg=COLORS['text_subtle']).pack(anchor='w', pady=(0, 6))
        
        # Date de début
        tk.Label(frame, text="Date de début",
                 font=FONTS['small'], bg=COLORS['bg_panel'],
                 fg=COLORS['text_muted']).pack(anchor='w')
        
        start_frame = tk.Frame(frame, bg=COLORS['bg_input'],
                               highlightbackground=COLORS['border'],
                               highlightthickness=1)
        start_frame.pack(fill='x', pady=(2, 8))
        
        tk.Entry(start_frame, textvariable=self.start_date,
                 bg=COLORS['bg_input'], fg=COLORS['accent_green'],
                 font=FONTS['mono'], insertbackground=COLORS['accent'],
                 relief='flat', bd=8).pack(fill='x')
        
        # Date de fin
        tk.Label(frame, text="Date de fin",
                 font=FONTS['small'], bg=COLORS['bg_panel'],
                 fg=COLORS['text_muted']).pack(anchor='w')
        
        end_frame = tk.Frame(frame, bg=COLORS['bg_input'],
                             highlightbackground=COLORS['border'],
                             highlightthickness=1)
        end_frame.pack(fill='x', pady=(2, 0))
        
        tk.Entry(end_frame, textvariable=self.end_date,
                 bg=COLORS['bg_input'], fg=COLORS['accent_orange'],
                 font=FONTS['mono'], insertbackground=COLORS['accent'],
                 relief='flat', bd=8).pack(fill='x')
    
    def _build_actions_section(self, parent):
        """Section boutons d'action."""
        self._section_header(parent, 'ACTIONS', '⚡')
        
        frame = tk.Frame(parent, bg=COLORS['bg_panel'], padx=16)
        frame.pack(fill='x')
        
        # Bouton analyse complète
        self.analyze_btn = ModernButton(
            frame, text="Lancer l'Analyse Complète", icon='▶',
            command=self._run_full_analysis,
            color='accent_green'
        )
        self.analyze_btn.pack(fill='x', pady=(0, 6))
        
        # Boutons individuels
        tasks = [
            ("Top 5 IPs", 'accent', self._run_top5_ips, '🔝'),
            ("IPs avec 10+ accès", 'accent', self._run_ip10plus, '📊'),
            ("Top 10 Requêtes", 'accent', self._run_top10_requests, '🔗'),
            ("URLs 404", 'accent_red', self._run_404_urls, '❌'),
        ]
        
        for text, color, cmd, icon in tasks:
            btn = ModernButton(frame, text=text, icon=icon,
                               command=cmd, color=color)
            btn.pack(fill='x', pady=2)
        
        # Barre de progression
        self.progress = ttk.Progressbar(
            frame, mode='indeterminate',
            style='TProgressbar'
        )
        self.progress.pack(fill='x', pady=(10, 0))
    
    def _build_export_section(self, parent):
        """Section export."""
        self._section_header(parent, 'EXPORTER', '💾')
        
        frame = tk.Frame(parent, bg=COLORS['bg_panel'], padx=16)
        frame.pack(fill='x', pady=(0, 20))
        
        export_btns = [
            ("Exporter en TXT", self._export_txt, 'accent_purple'),
            ("Exporter en JSON", self._export_json, 'accent_orange'),
        ]
        
        for text, cmd, color in export_btns:
            ModernButton(frame, text=text, command=cmd,
                         color=color).pack(fill='x', pady=2)
        
        # Script Bash
        self._section_header(parent, 'SCRIPT BASH', '🖥')
        
        bash_frame = tk.Frame(parent, bg=COLORS['bg_panel'], padx=16)
        bash_frame.pack(fill='x', pady=(0, 20))
        
        bash_tasks = [
            ("Bash: Top 5 IPs", lambda: self._run_bash('top5_ip')),
            ("Bash: IPs 10+", lambda: self._run_bash('ip_10plus')),
            ("Bash: Top 10 Req.", lambda: self._run_bash('top10_req')),
            ("Bash: URLs 404", lambda: self._run_bash('404_urls')),
        ]
        
        for text, cmd in bash_tasks:
            btn = tk.Label(
                bash_frame, text=text, cursor='hand2',
                font=FONTS['small'], bg=COLORS['bg_panel'],
                fg=COLORS['accent'], pady=4
            )
            btn.pack(anchor='w')
            btn.bind('<Button-1>', lambda e, c=cmd: c())
            btn.bind('<Enter>', lambda e, w=btn: w.config(fg=COLORS['text_primary']))
            btn.bind('<Leave>', lambda e, w=btn: w.config(fg=COLORS['accent']))
    
    def _build_right_panel(self, parent):
        """Zone principale avec onglets de résultats."""
        right = tk.Frame(parent, bg=COLORS['bg_dark'])
        right.pack(side='left', fill='both', expand=True)
        
        # Séparateur
        tk.Frame(right, bg=COLORS['border'], width=1).pack(side='left', fill='y')
        
        content = tk.Frame(right, bg=COLORS['bg_dark'])
        content.pack(fill='both', expand=True)
        
        # Cartes de statistiques
        self._build_stats_bar(content)
        
        # Notebook (onglets)
        self.notebook = ttk.Notebook(content, style='TNotebook')
        self.notebook.pack(fill='both', expand=True, padx=12, pady=(0, 12))
        
        self._build_tab_overview()
        self._build_tab_top5()
        self._build_tab_ip10()
        self._build_tab_top10()
        self._build_tab_404()
        self._build_tab_bash()
    
    def _build_stats_bar(self, parent):
        """Barre de statistiques rapides."""
        bar = tk.Frame(parent, bg=COLORS['bg_dark'])
        bar.pack(fill='x', padx=12, pady=12)
        
        self.stat_cards = {}
        stats = [
            ('total',    'Total Entrées', '—', 'accent'),
            ('unique_ip','IPs Uniques',   '—', 'accent_purple'),
            ('s200',     'Succès 200',    '—', 'accent_green'),
            ('s404',     'Erreurs 404',   '—', 'accent_red'),
            ('s5xx',     'Erreurs 5xx',   '—', 'accent_orange'),
        ]
        
        for key, title, val, color in stats:
            card = StatCard(bar, title, val, color)
            card.pack(side='left', fill='both', expand=True, padx=3)
            self.stat_cards[key] = card
    
    def _tab_frame(self, title, icon=''):
        """Créer un frame pour un onglet."""
        frame = tk.Frame(self.notebook, bg=COLORS['bg_dark'])
        self.notebook.add(frame, text=f"  {icon} {title}  ")
        return frame
    
    def _build_tab_overview(self):
        """Onglet Vue d'ensemble."""
        frame = self._tab_frame("Vue d'ensemble", "📋")
        
        # Zone de texte pour le rapport
        text_frame = tk.Frame(frame, bg=COLORS['bg_card'],
                              highlightbackground=COLORS['border'],
                              highlightthickness=1)
        text_frame.pack(fill='both', expand=True, padx=12, pady=12)
        
        self.overview_text = scrolledtext.ScrolledText(
            text_frame,
            bg=COLORS['bg_card'], fg=COLORS['text_primary'],
            font=FONTS['mono'], insertbackground=COLORS['accent'],
            relief='flat', bd=12,
            wrap='none',
            state='disabled'
        )
        self.overview_text.pack(fill='both', expand=True)
        
        # Tags de couleur
        self.overview_text.tag_configure('header',
                                          foreground=COLORS['accent'],
                                          font=('Courier', 11, 'bold'))
        self.overview_text.tag_configure('value',
                                          foreground=COLORS['accent_green'])
        self.overview_text.tag_configure('muted',
                                          foreground=COLORS['text_muted'])
        self.overview_text.tag_configure('warning',
                                          foreground=COLORS['accent_orange'])
        self.overview_text.tag_configure('error',
                                          foreground=COLORS['accent_red'])
        
        self._set_welcome_text()
    
    def _set_welcome_text(self):
        """Afficher le message de bienvenue."""
        self.overview_text.config(state='normal')
        self.overview_text.delete('1.0', 'end')
        
        welcome = """
  ╔══════════════════════════════════════════════════════════╗
  ║          ANALYSEUR DE JOURNAUX NGINX v1.0               ║
  ╚══════════════════════════════════════════════════════════╝

  Bienvenue dans l'analyseur de journaux Nginx.

  DÉMARRAGE RAPIDE:
  ─────────────────
  1. Cliquez sur "Parcourir" pour sélectionner votre fichier .log
  2. Ajustez la plage de dates si nécessaire
  3. Cliquez sur "Lancer l'Analyse Complète"
  4. Naviguez entre les onglets pour explorer les résultats

  TÂCHES DISPONIBLES:
  ────────────────────
  ① Top 5 IPs       — Les adresses IP avec le plus d'accès
  ② IPs 10+ accès   — IPs ayant accédé au moins 10 fois
  ③ Top 10 Requêtes — Requêtes les plus fréquentes (hors statiques)
  ④ URLs 404        — Ressources introuvables (erreur 404)

  EXPORT:
  ───────
  • Format TXT  — Rapport lisible pour archivage
  • Format JSON — Données structurées pour traitement

"""
        self.overview_text.insert('end', welcome, 'muted')
        self.overview_text.config(state='disabled')
    
    def _build_tab_top5(self):
        """Onglet Top 5 IPs."""
        frame = self._tab_frame("Top 5 IPs", "🔝")
        
        # En-tête
        header = tk.Frame(frame, bg=COLORS['bg_dark'], pady=10, padx=12)
        header.pack(fill='x')
        tk.Label(header, text="Top 5 adresses IP par nombre d'accès",
                 font=FONTS['heading'], bg=COLORS['bg_dark'],
                 fg=COLORS['text_primary']).pack(side='left')
        
        # Table
        self.top5_table = ResultTable(
            frame,
            columns=[
                ('rank', '#', 40),
                ('ip', 'Adresse IP', 180),
                ('count', 'Nombre d\'accès', 140),
                ('bar', 'Proportion relative', 280),
            ]
        )
        self.top5_table.pack(fill='both', expand=True, padx=12, pady=(0, 12))
        self.top5_table.tag_configure('top1', foreground=COLORS['accent_orange'])
        self.top5_table.tag_configure('top2', foreground=COLORS['text_muted'])
        self.top5_table.tag_configure('top3', foreground=COLORS['accent'])
    
    def _build_tab_ip10(self):
        """Onglet IPs 10+ accès."""
        frame = self._tab_frame("IPs 10+", "📊")
        
        header = tk.Frame(frame, bg=COLORS['bg_dark'], pady=10, padx=12)
        header.pack(fill='x')
        tk.Label(header, text="Adresses IP avec au moins 10 accès",
                 font=FONTS['heading'], bg=COLORS['bg_dark'],
                 fg=COLORS['text_primary']).pack(side='left')
        
        self.ip10_count_label = tk.Label(
            header, text="",
            font=FONTS['small'], bg=COLORS['bg_dark'],
            fg=COLORS['text_muted']
        )
        self.ip10_count_label.pack(side='right')
        
        self.ip10_table = ResultTable(
            frame,
            columns=[
                ('ip', 'Adresse IP', 200),
                ('count', 'Nombre d\'accès', 150),
                ('category', 'Catégorie', 120),
            ]
        )
        self.ip10_table.pack(fill='both', expand=True, padx=12, pady=(0, 12))
        self.ip10_table.tag_configure('high', foreground=COLORS['accent_red'])
        self.ip10_table.tag_configure('medium', foreground=COLORS['accent_orange'])
        self.ip10_table.tag_configure('low', foreground=COLORS['accent_green'])
    
    def _build_tab_top10(self):
        """Onglet Top 10 Requêtes."""
        frame = self._tab_frame("Top 10 Req.", "🔗")
        
        header = tk.Frame(frame, bg=COLORS['bg_dark'], pady=10, padx=12)
        header.pack(fill='x')
        tk.Label(header, text="Top 10 requêtes (fichiers statiques exclus)",
                 font=FONTS['heading'], bg=COLORS['bg_dark'],
                 fg=COLORS['text_primary']).pack(side='left')
        
        self.top10_table = ResultTable(
            frame,
            columns=[
                ('rank', '#', 40),
                ('path', 'Chemin de la requête', 340),
                ('count', 'Appels', 100),
                ('bar', 'Fréquence', 240),
            ]
        )
        self.top10_table.pack(fill='both', expand=True, padx=12, pady=(0, 12))
        self.top10_table.tag_configure('api', foreground=COLORS['accent'])
        self.top10_table.tag_configure('page', foreground=COLORS['accent_green'])
    
    def _build_tab_404(self):
        """Onglet URLs 404."""
        frame = self._tab_frame("URLs 404", "❌")
        
        header = tk.Frame(frame, bg=COLORS['bg_dark'], pady=10, padx=12)
        header.pack(fill='x')
        tk.Label(header, text="Ressources introuvables (statut HTTP 404)",
                 font=FONTS['heading'], bg=COLORS['bg_dark'],
                 fg=COLORS['text_primary']).pack(side='left')
        
        self.total_404_label = tk.Label(
            header, text="",
            font=FONTS['badge'], bg=COLORS['bg_dark'],
            fg=COLORS['accent_red']
        )
        self.total_404_label.pack(side='right')
        
        self.url404_table = ResultTable(
            frame,
            columns=[
                ('path', 'URL (chemin)', 380),
                ('count', 'Occurrences', 120),
                ('note', 'Note', 200),
            ]
        )
        self.url404_table.pack(fill='both', expand=True, padx=12, pady=(0, 12))
        self.url404_table.tag_configure('attack', foreground=COLORS['accent_red'])
        self.url404_table.tag_configure('normal', foreground=COLORS['accent_orange'])
    
    def _build_tab_bash(self):
        """Onglet sortie Bash."""
        frame = self._tab_frame("Sortie Bash", "🖥")
        
        header = tk.Frame(frame, bg=COLORS['bg_dark'], pady=10, padx=12)
        header.pack(fill='x')
        tk.Label(header, text="Sortie du script shell d'analyse",
                 font=FONTS['heading'], bg=COLORS['bg_dark'],
                 fg=COLORS['text_primary']).pack(side='left')
        
        ModernButton(header, text="Effacer", command=self._clear_bash_output,
                     color='accent_red').pack(side='right')
        
        text_frame = tk.Frame(frame, bg=COLORS['bg_card'],
                              highlightbackground=COLORS['border'],
                              highlightthickness=1)
        text_frame.pack(fill='both', expand=True, padx=12, pady=(0, 12))
        
        self.bash_output = scrolledtext.ScrolledText(
            text_frame,
            bg=COLORS['bg_dark'], fg=COLORS['accent_green'],
            font=('Courier', 10), insertbackground=COLORS['accent'],
            relief='flat', bd=12, state='disabled'
        )
        self.bash_output.pack(fill='both', expand=True)
    
    def _build_status_bar(self):
        """Barre de statut en bas."""
        bar = tk.Frame(self, bg=COLORS['bg_panel'], pady=6, padx=16)
        bar.pack(fill='x', side='bottom')
        
        tk.Frame(bar, bg=COLORS['border'], height=1).pack(fill='x', side='top')
        
        inner = tk.Frame(bar, bg=COLORS['bg_panel'])
        inner.pack(fill='x', pady=4)
        
        self.status_indicator = tk.Label(
            inner, text='●', font=FONTS['small'],
            bg=COLORS['bg_panel'], fg=COLORS['accent_green']
        )
        self.status_indicator.pack(side='left')
        
        tk.Label(inner, textvariable=self.status_text,
                 font=FONTS['small'], bg=COLORS['bg_panel'],
                 fg=COLORS['text_muted']).pack(side='left', padx=6)
        
        # Infos système
        self.time_label = tk.Label(
            inner, text=datetime.now().strftime('%H:%M:%S'),
            font=FONTS['small'], bg=COLORS['bg_panel'],
            fg=COLORS['text_subtle']
        )
        self.time_label.pack(side='right')
        self._update_clock()
    
    def _update_clock(self):
        """Mettre à jour l'horloge."""
        self.time_label.config(text=datetime.now().strftime('%H:%M:%S'))
        self.after(1000, self._update_clock)
    
    # ── ACTIONS ─────────────────────────────────────────────────────────────
    
    def _browse_file(self):
        """Ouvrir un sélecteur de fichier."""
        file_path = filedialog.askopenfilename(
            title="Sélectionner un fichier de log Nginx",
            filetypes=[
                ("Fichiers Log", "*.log"),
                ("Tous les fichiers", "*.*"),
            ]
        )
        if file_path:
            self.log_file.set(file_path)
            self._load_file_info(file_path)
    
    def _load_file_info(self, file_path):
        """Afficher les informations du fichier sélectionné."""
        try:
            size = os.path.getsize(file_path)
            with open(file_path) as f:
                lines = sum(1 for _ in f)
            
            size_str = f"{size/1024:.1f} KB" if size < 1024*1024 else f"{size/1024/1024:.1f} MB"
            self.file_info.config(
                text=f"📄 {os.path.basename(file_path)}\n"
                     f"   {lines:,} lignes  •  {size_str}",
                fg=COLORS['accent_green']
            )
        except Exception as e:
            self.file_info.config(text=f"⚠ Erreur: {e}", fg=COLORS['accent_red'])
    
    def _validate_input(self):
        """Valider les entrées avant l'analyse."""
        if not self.log_file.get():
            messagebox.showerror("Erreur", "Veuillez sélectionner un fichier de log.")
            return False
        if not os.path.exists(self.log_file.get()):
            messagebox.showerror("Erreur", f"Fichier introuvable:\n{self.log_file.get()}")
            return False
        return True
    
    def _set_status(self, text, color='text_muted'):
        """Mettre à jour la barre de statut."""
        self.status_text.set(text)
        self.status_indicator.config(fg=COLORS.get(color, color))
    
    def _start_loading(self):
        """Démarrer l'indicateur de chargement."""
        self.is_analyzing = True
        self.progress.start(10)
        self.status_indicator.config(fg=COLORS['accent_orange'])
    
    def _stop_loading(self):
        """Arrêter l'indicateur de chargement."""
        self.is_analyzing = False
        self.progress.stop()
        self.status_indicator.config(fg=COLORS['accent_green'])
    
    def _make_bar(self, value, max_value, width=20):
        """Créer une barre de progression ASCII."""
        if max_value == 0:
            return ''
        filled = int(value / max_value * width)
        return '█' * filled + '░' * (width - filled)
    
    # ── ANALYSES ────────────────────────────────────────────────────────────
    
    def _run_full_analysis(self):
        """Lancer l'analyse complète."""
        if not self._validate_input():
            return
        
        def analyze():
            self._start_loading()
            self._set_status("Analyse en cours...", 'accent_orange')
            
            try:
                log_file = self.log_file.get()
                start = self.start_date.get() or None
                end = self.end_date.get() or None
                
                self.results = analyze_log(log_file, start, end)
                self.entries, _ = parse_log_file(log_file)
                
                self.after(0, self._update_all_ui)
                self.after(0, lambda: self._set_status(
                    f"Analyse terminée — {self.results['total_entries']:,} entrées traitées",
                    'accent_green'
                ))
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Erreur d'analyse", str(e)))
                self.after(0, lambda: self._set_status(f"Erreur: {e}", 'accent_red'))
            finally:
                self.after(0, self._stop_loading)
        
        threading.Thread(target=analyze, daemon=True).start()
    
    def _update_all_ui(self):
        """Mettre à jour toute l'interface avec les résultats."""
        r = self.results
        stats = r.get('stats', {})
        
        # Cartes statistiques
        self.stat_cards['total'].update_value(f"{r['total_entries']:,}")
        self.stat_cards['unique_ip'].update_value(f"{stats.get('unique_ips', 0):,}")
        self.stat_cards['s200'].update_value(f"{stats.get('total_200', 0):,}")
        self.stat_cards['s404'].update_value(f"{stats.get('total_404', 0):,}")
        self.stat_cards['s5xx'].update_value(f"{stats.get('total_5xx', 0):,}")
        
        # Onglet vue d'ensemble
        self._update_overview_text()
        
        # Tableaux individuels
        self._update_top5_table()
        self._update_ip10_table()
        self._update_top10_table()
        self._update_404_table()
        
        # Switcher vers l'onglet résumé
        self.notebook.select(0)
    
    def _update_overview_text(self):
        """Mettre à jour le texte de vue d'ensemble."""
        r = self.results
        stats = r.get('stats', {})
        
        self.overview_text.config(state='normal')
        self.overview_text.delete('1.0', 'end')
        
        def ins(text, tag=''):
            self.overview_text.insert('end', text, tag)
        
        ins("  RAPPORT D'ANALYSE\n", 'header')
        ins(f"  {'═'*56}\n", 'muted')
        ins(f"  Fichier  : {r['file']}\n", 'muted')
        ins(f"  Analysé  : {r['analyzed_at'][:19]}\n", 'muted')
        ins(f"  Plage    : {r['date_range_actual']['start']} → {r['date_range_actual']['end']}\n", 'muted')
        ins("\n")
        
        ins("  STATISTIQUES GÉNÉRALES\n", 'header')
        ins(f"  {'─'*56}\n", 'muted')
        ins(f"  Total entrées       : ", 'muted')
        ins(f"{r['total_entries']:>8,}\n", 'value')
        ins(f"  IPs uniques         : ", 'muted')
        ins(f"{stats.get('unique_ips',0):>8,}\n", 'value')
        ins(f"  Chemins uniques     : ", 'muted')
        ins(f"{stats.get('unique_paths',0):>8,}\n", 'value')
        ins(f"  Requêtes 200 OK     : ", 'muted')
        ins(f"{stats.get('total_200',0):>8,}\n", 'value')
        ins(f"  Erreurs 404         : ", 'muted')
        ins(f"{stats.get('total_404',0):>8,}\n", 'error')
        ins(f"  Erreurs 5xx         : ", 'muted')
        ins(f"{stats.get('total_5xx',0):>8,}\n", 'warning')
        ins(f"  Taille moy. réponse : ", 'muted')
        ins(f"{stats.get('avg_response_size',0):>6,} octets\n", 'value')
        ins("\n")
        
        # Top 5 IPs
        ins("  TOP 5 ADRESSES IP\n", 'header')
        ins(f"  {'─'*56}\n", 'muted')
        top5 = r.get('top5_ips', [])
        max_count = top5[0][1] if top5 else 1
        for i, (ip, count) in enumerate(top5, 1):
            bar = self._make_bar(count, max_count, 20)
            ins(f"  {i}. ", 'muted')
            ins(f"{ip:<18}", 'value')
            ins(f"  {count:>6} ", 'muted')
            ins(f"[{bar}]\n", 'muted')
        ins("\n")
        
        # Top 10 requêtes
        ins("  TOP 10 REQUÊTES (hors statiques)\n", 'header')
        ins(f"  {'─'*56}\n", 'muted')
        top10 = r.get('top10_requests', [])
        max_req = top10[0][1] if top10 else 1
        for i, (path, count) in enumerate(top10, 1):
            bar = self._make_bar(count, max_req, 15)
            ins(f"  {i:2}. ", 'muted')
            ins(f"{path:<35}", 'value')
            ins(f" {count:>5} [{bar}]\n", 'muted')
        ins("\n")
        
        self.overview_text.config(state='disabled')
    
    def _update_top5_table(self):
        """Mettre à jour le tableau Top 5 IPs."""
        self.top5_table.clear()
        top5 = self.results.get('top5_ips', [])
        max_count = top5[0][1] if top5 else 1
        
        tags_map = {1: 'top1', 2: 'top2', 3: 'top3'}
        
        for i, (ip, count) in enumerate(top5, 1):
            bar = self._make_bar(count, max_count, 30)
            tag = tags_map.get(i, '')
            self.top5_table.insert_row(
                (i, ip, f"{count:,}", bar),
                tags=(tag,) if tag else ()
            )
    
    def _update_ip10_table(self):
        """Mettre à jour le tableau IPs 10+."""
        self.ip10_table.clear()
        ips = self.results.get('ips_10plus', [])
        
        self.ip10_count_label.config(
            text=f"{len(ips)} adresse(s) trouvée(s)"
        )
        
        for ip, count in ips:
            if count >= 500:
                tag, cat = 'high', '🔴 Très élevé'
            elif count >= 100:
                tag, cat = 'medium', '🟡 Élevé'
            else:
                tag, cat = 'low', '🟢 Normal'
            
            self.ip10_table.insert_row((ip, f"{count:,}", cat), tags=(tag,))
    
    def _update_top10_table(self):
        """Mettre à jour le tableau Top 10 requêtes."""
        self.top10_table.clear()
        top10 = self.results.get('top10_requests', [])
        max_count = top10[0][1] if top10 else 1
        
        for i, (path, count) in enumerate(top10, 1):
            bar = self._make_bar(count, max_count, 25)
            tag = 'api' if path.startswith('/api') else 'page'
            self.top10_table.insert_row(
                (i, path, f"{count:,}", bar),
                tags=(tag,)
            )
    
    def _update_404_table(self):
        """Mettre à jour le tableau 404."""
        self.url404_table.clear()
        urls = self.results.get('urls_404', [])
        
        total = sum(c for _, c in urls)
        self.total_404_label.config(text=f"Total: {total:,} erreurs 404")
        
        attack_patterns = {'/wp-admin', '/phpmyadmin', '/admin', '/config', '/.env'}
        
        for path, count in urls:
            is_attack = any(p in path for p in attack_patterns)
            tag = 'attack' if is_attack else 'normal'
            note = '⚠ Tentative d\'intrusion' if is_attack else '— Ressource manquante'
            self.url404_table.insert_row((path, f"{count:,}", note), tags=(tag,))
    
    # ── ANALYSES INDIVIDUELLES ───────────────────────────────────────────────
    
    def _run_task(self, task_name, task_func):
        """Exécuter une tâche individuelle."""
        if not self._validate_input():
            return
        
        def run():
            self._start_loading()
            self._set_status(f"Analyse: {task_name}...", 'accent_orange')
            try:
                entries, _ = parse_log_file(self.log_file.get())
                self.entries = entries
                start = parse_user_date(self.start_date.get()) if self.start_date.get() else None
                end = parse_user_date(self.end_date.get()) if self.end_date.get() else None
                task_func(entries, start, end)
                self.after(0, lambda: self._set_status(f"{task_name} terminé", 'accent_green'))
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Erreur", str(e)))
            finally:
                self.after(0, self._stop_loading)
        
        threading.Thread(target=run, daemon=True).start()
    
    def _run_top5_ips(self):
        def do(entries, start, end):
            top5 = get_top5_ips(entries, start)
            total = len(entries)
            self.after(0, lambda: self._show_top5_only(top5, total))
        self._run_task("Top 5 IPs", do)
    
    def _show_top5_only(self, top5, total):
        self.top5_table.clear()
        max_c = top5[0][1] if top5 else 1
        tags_map = {1: 'top1', 2: 'top2', 3: 'top3'}
        for i, (ip, c) in enumerate(top5, 1):
            bar = self._make_bar(c, max_c, 30)
            tag = tags_map.get(i, '')
            self.top5_table.insert_row((i, ip, f"{c:,}", bar),
                                       tags=(tag,) if tag else ())
        self.notebook.select(1)
    
    def _run_ip10plus(self):
        def do(entries, start, end):
            ips = get_ips_10plus(entries, start, end)
            self.after(0, lambda: self._show_ip10_only(ips))
        self._run_task("IPs 10+", do)
    
    def _show_ip10_only(self, ips):
        self.ip10_table.clear()
        self.ip10_count_label.config(text=f"{len(ips)} adresse(s)")
        for ip, count in ips:
            if count >= 500:
                tag, cat = 'high', '🔴 Très élevé'
            elif count >= 100:
                tag, cat = 'medium', '🟡 Élevé'
            else:
                tag, cat = 'low', '🟢 Normal'
            self.ip10_table.insert_row((ip, f"{count:,}", cat), tags=(tag,))
        self.notebook.select(2)
    
    def _run_top10_requests(self):
        def do(entries, start, end):
            top10 = get_top10_requests(entries)
            self.after(0, lambda: self._show_top10_only(top10))
        self._run_task("Top 10 Requêtes", do)
    
    def _show_top10_only(self, top10):
        self.top10_table.clear()
        max_c = top10[0][1] if top10 else 1
        for i, (path, c) in enumerate(top10, 1):
            bar = self._make_bar(c, max_c, 25)
            tag = 'api' if path.startswith('/api') else 'page'
            self.top10_table.insert_row((i, path, f"{c:,}", bar), tags=(tag,))
        self.notebook.select(3)
    
    def _run_404_urls(self):
        def do(entries, start, end):
            urls = get_404_urls(entries)
            self.after(0, lambda: self._show_404_only(urls))
        self._run_task("URLs 404", do)
    
    def _show_404_only(self, urls):
        self.url404_table.clear()
        total = sum(c for _, c in urls)
        self.total_404_label.config(text=f"Total: {total:,} erreurs 404")
        attack_patterns = {'/wp-admin', '/phpmyadmin', '/admin', '/config', '/.env'}
        for path, count in urls:
            is_attack = any(p in path for p in attack_patterns)
            tag = 'attack' if is_attack else 'normal'
            note = '⚠ Tentative d\'intrusion' if is_attack else '— Ressource manquante'
            self.url404_table.insert_row((path, f"{count:,}", note), tags=(tag,))
        self.notebook.select(4)
    
    def _run_bash(self, task):
        """Exécuter le script bash."""
        if not self._validate_input():
            return
        
        from analyzer import run_bash_analysis
        
        def do():
            self._start_loading()
            self._set_status(f"Script Bash: {task}...", 'accent_orange')
            try:
                output = run_bash_analysis(
                    self.log_file.get(), task,
                    self.start_date.get() or None,
                    self.end_date.get() or None
                )
                self.after(0, lambda: self._append_bash_output(task, output))
            except Exception as e:
                self.after(0, lambda: self._append_bash_output(task, f"Erreur: {e}"))
            finally:
                self.after(0, self._stop_loading)
                self.after(0, lambda: self._set_status("Bash terminé", 'accent_green'))
        
        threading.Thread(target=do, daemon=True).start()
    
    def _append_bash_output(self, task, output):
        """Ajouter la sortie bash au terminal."""
        self.bash_output.config(state='normal')
        self.bash_output.insert('end', f"\n{'═'*50}\n")
        self.bash_output.insert('end', f"$ bash analyze.sh -t {task}\n")
        self.bash_output.insert('end', f"{'═'*50}\n")
        # Nettoyer les codes ANSI
        import re
        clean = re.sub(r'\x1b\[[0-9;]*m', '', output)
        self.bash_output.insert('end', clean)
        self.bash_output.see('end')
        self.bash_output.config(state='disabled')
        self.notebook.select(5)
    
    def _clear_bash_output(self):
        """Effacer la sortie bash."""
        self.bash_output.config(state='normal')
        self.bash_output.delete('1.0', 'end')
        self.bash_output.config(state='disabled')
    
    # ── EXPORT ─────────────────────────────────────────────────────────────
    
    def _export_txt(self):
        """Exporter en format texte."""
        if not self.results:
            messagebox.showwarning("Attention", "Lancez d'abord une analyse.")
            return
        
        file_path = filedialog.asksaveasfilename(
            title="Enregistrer le rapport TXT",
            defaultextension=".txt",
            filetypes=[("Fichiers texte", "*.txt")]
        )
        if file_path:
            save_results_text(self.results, file_path)
            messagebox.showinfo("Export réussi", f"Rapport sauvegardé:\n{file_path}")
    
    def _export_json(self):
        """Exporter en format JSON."""
        if not self.results:
            messagebox.showwarning("Attention", "Lancez d'abord une analyse.")
            return
        
        file_path = filedialog.asksaveasfilename(
            title="Enregistrer le rapport JSON",
            defaultextension=".json",
            filetypes=[("Fichiers JSON", "*.json")]
        )
        if file_path:
            save_results_json(self.results, file_path)
            messagebox.showinfo("Export réussi", f"Données JSON sauvegardées:\n{file_path}")


# ──────────────────────────────────────────────────────────────────────────────
# POINT D'ENTRÉE
# ──────────────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    app = NginxAnalyzerApp()
    app.mainloop()
