#!/usr/bin/env python3
"""Escribe la barra lateral, la cabecera y las pestañas del móvil en las páginas del panel.

La navegación se define una sola vez aquí. Tras cambiarla:

    python3 scripts/sync-shell.py          # reescribe panel/*.html
    python3 scripts/sync-shell.py --check  # falla si alguna página no está al día
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

PANEL = Path(__file__).resolve().parents[1] / "panel"

# (clave de la sección, [(página, icono, clave de texto, texto)])
NAV = [
    (None, [("index.html", "layout-dashboard", "nav.dashboard", "Inicio")]),
    (("nav.secScan", "Escaneo"), [
        ("active-scans.html", "radar", "nav.scans", "Escaneos"),
        ("engagement.html", "activity", "nav.engagement", "Sesión en vivo"),
        ("compare.html", "git-compare", "nav.compare", "Comparar escaneos"),
    ]),
    (("nav.secFindings", "Hallazgos"), [
        ("vulnerabilities.html", "bug", "nav.vulns", "Vulnerabilidades"),
        ("critical-findings.html", "triangle-alert", "nav.critical", "Críticos y altos"),
        ("assets.html", "server", "nav.assets", "Activos"),
    ]),
    (("nav.secAnalysis", "Análisis"), [
        ("osint.html", "binoculars", "nav.osint", "OSINT"),
        ("ad-assessment.html", "network", "nav.ad", "Active Directory"),
        ("attack-graph.html", "share-2", "nav.graph", "Grafo de ataque"),
        ("kill-chain.html", "git-branch", "nav.killchain", "Kill Chain"),
        ("mitre.html", "shield", "nav.mitre", "MITRE ATT&amp;CK"),
    ]),
    (("nav.secReport", "Informe y cumplimiento"), [
        ("reporting.html", "file-text", "nav.reporting", "Informes"),
        ("remediation-plan.html", "list-checks", "nav.remPlan", "Plan de remediación"),
        ("remediation-metrics.html", "gauge", "nav.metrics", "Métricas de cierre"),
        ("gdpr-alignment.html", "scale", "nav.gdpr", "Alineación RGPD"),
        ("maturity-index.html", "grid-3x3", "nav.maturity", "Matriz de riesgos"),
    ]),
]

# Páginas de detalle: qué entrada del menú queda marcada
PARENT = {
    "comprehensive-report.html": "reporting.html",
    "executive-summary.html": "reporting.html",
    "findings-summary.html": "reporting.html",
    "report-preview.html": "reporting.html",
    "finding-detail.html": "vulnerabilities.html",
    "graph-evidence.html": "attack-graph.html",
    "remediation-detail.html": "critical-findings.html",
    "remediation-complete.html": "critical-findings.html",
    "verification-request.html": "critical-findings.html",
    "tool-approval.html": "engagement.html",
    "start-engagement.html": "active-scans.html",
}

# Pestañas del móvil: (página, icono, clave, texto). La quinta es «Más».
TABS = [
    ("index.html", "layout-dashboard", "nav.dashboard", "Inicio"),
    ("active-scans.html", "radar", "nav.scans", "Escaneos"),
    ("vulnerabilities.html", "bug", "nav.secFindings", "Hallazgos"),
    ("reporting.html", "file-text", "nav.reporting", "Informes"),
]
TAB_OF = {"critical-findings.html": "vulnerabilities.html", "engagement.html": "active-scans.html", "compare.html": "active-scans.html"}


def current(is_current: bool) -> str:
    return ' aria-current="page"' if is_current else ""


def sidebar(page: str) -> str:
    here = PARENT.get(page, page)
    out = [
        '<nav data-app-nav class="ds-side" data-i18n-aria="aria.mainNav" aria-label="Principal">',
        '<a class="ds-brand" href="index.html"><img src="vendor/logo-mark.webp" width="38" height="38" alt=""/>'
        '<span><b data-i18n="brand">Dark Spear</b><small data-i18n="brand.tagline">Consola SecOps</small></span></a>',
        '<div class="ds-side-list" data-nav-list>',
    ]
    for section, links in NAV:
        out.append('<div class="ds-group">')
        if section:
            out.append(f'<p data-i18n="{section[0]}">{section[1]}</p>')
        for href, icon, key, text in links:
            out.append(
                f'<a href="{href}"{current(href == here)}><i data-lucide="{icon}"></i>'
                f'<span data-i18n="{key}">{text}</span></a>'
            )
        out.append("</div>")
    out += [
        "</div>",
        '<div class="ds-side-foot">',
        f'<a class="ds-account" href="profile.html"{current(page == "profile.html")}>'
        '<span class="ds-ava" data-operator-avatar>DS</span>'
        '<span><b data-operator-name data-i18n="nav.profile">Tu perfil</b>'
        '<small data-operator-role data-i18n="nav.profileHint">Nombre, foto y cargo</small></span></a>',
        "</div>",
        "</nav>",
    ]
    return "\n".join(out)


def tabbar(page: str) -> str:
    here = PARENT.get(page, page)
    here = TAB_OF.get(here, here)
    in_tabs = any(here == t[0] for t in TABS)
    out = ['<nav class="ds-tabs" data-i18n-aria="aria.tabNav" aria-label="Pestañas">']
    for href, icon, key, text in TABS:
        out.append(
            f'<a href="{href}"{current(href == here)}><i data-lucide="{icon}"></i>'
            f'<span data-i18n="{key}">{text}</span></a>'
        )
    out.append(
        f'<button type="button" data-more-open aria-haspopup="dialog"{current(not in_tabs)}>'
        '<i data-lucide="ellipsis"></i><span data-i18n="nav.more">Más</span></button>'
    )
    out.append("</nav>")
    return "\n".join(out)


def header(page: str) -> str:
    return "\n".join([
        '<header data-app-header class="ds-top">',
        '<button type="button" class="k-iconbtn ds-wide" data-sidebar-toggle aria-expanded="true" data-i18n-aria="aria.sidebarHide" aria-label="Ocultar menú"><i data-lucide="panel-left-close"></i></button>',
        '<a class="ds-brand-m" href="index.html" aria-label="Dark Spear"><img src="vendor/logo-mark.webp" width="34" height="34" alt=""/><b>Dark Spear</b></a>',
        '<button type="button" class="k-search" aria-haspopup="dialog" data-i18n-aria="search.placeholder" aria-label="Buscar"><i data-lucide="search"></i><span data-i18n="search.placeholder">Buscar</span><kbd class="k-kbd">Ctrl K</kbd></button>',
        '<span class="ds-grow"></span>',
        '<div class="ds-lang ds-wide" role="group" data-i18n-aria="aria.langSwitch" aria-label="Idioma"><button type="button" data-lang="es" aria-pressed="true">ES</button><button type="button" data-lang="en" aria-pressed="false">EN</button></div>',
        '<button type="button" class="ds-theme ds-wide" data-switch="theme" role="switch" aria-checked="false" data-i18n-aria="aria.themeSwitch" aria-label="Tema"><i data-lucide="sun"></i><i data-lucide="moon"></i><span></span></button>',
        '<span class="ds-help-slot" data-help-slot></span>',
        f'<a class="k-iconbtn ds-bell" href="notifications.html" data-i18n-aria="aria.notifications" aria-label="Avisos"{current(page == "notifications.html")}><i data-lucide="bell"></i><span class="bg-error hidden"></span></a>',
        f'<a class="k-iconbtn ds-wide" href="settings.html" data-i18n-aria="aria.settings" aria-label="Ajustes"{current(page == "settings.html")}><i data-lucide="settings"></i></a>',
        f'<a class="ds-new" href="start-engagement.html" data-i18n-aria="nav.newScan" aria-label="Nuevo escaneo"{current(page == "start-engagement.html")}><i data-lucide="plus"></i><span data-i18n="nav.newScan">Nuevo escaneo</span></a>',
        "</header>",
    ])


NAV_RE = re.compile(r"<nav data-app-nav.*?</nav>(?:\s*<nav class=\"ds-tabs\".*?</nav>)?", re.S)
HEAD_RE = re.compile(r"<header data-app-header.*?</header>", re.S)


def render(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    if not (NAV_RE.search(text) and HEAD_RE.search(text)):
        raise SystemExit(f"{path.name}: falta <nav data-app-nav> o <header data-app-header>")
    text = NAV_RE.sub(lambda _: sidebar(path.name) + "\n" + tabbar(path.name), text, count=1)
    return HEAD_RE.sub(lambda _: header(path.name), text, count=1)


def main() -> int:
    check = "--check" in sys.argv[1:]
    stale = []
    for path in sorted(PANEL.glob("*.html")):
        new = render(path)
        if new == path.read_text(encoding="utf-8"):
            continue
        stale.append(path.name)
        if not check:
            path.write_text(new, encoding="utf-8")
    if check and stale:
        print("Sin actualizar: " + ", ".join(stale))
        return 1
    print("Al día" if not stale else f"Reescritas: {len(stale)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
