#!/usr/bin/env python3
"""Prepara la web pública de la demo: el panel sin el motor ni el servidor, y siempre en modo demo.

    python3 scripts/build-demo.py _site
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

PANEL = Path(__file__).resolve().parents[1] / "panel"
LEFT_OUT = shutil.ignore_patterns("*.py", "*.ps1", "__pycache__", "engine", "engine-panel.js")

SHARE = """<meta name="description" content="Demo de Dark Spear con datos inventados: hallazgos, comparación de escaneos, plan de remediación e informe."/>
<meta property="og:title" content="Dark Spear · Demo"/>
<meta property="og:description" content="Consola para auditorías de seguridad autorizadas. Demo con datos inventados."/>
<meta property="og:image" content="https://heindall92.github.io/dark_spear/vendor/logo.png"/>
"""


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = Path(sys.argv[1])
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} ya existe y no está vacía")
    shutil.copytree(PANEL, out, ignore=LEFT_OUT, dirs_exist_ok=True)
    pages = sorted(out.glob("*.html"))
    for page in pages:
        text = page.read_text(encoding="utf-8")
        if text.count("<html ") != 1 or "vendor/demo.js" not in text:
            raise SystemExit(f"{page.name}: falta <html …> o vendor/demo.js")
        text = text.replace("<html ", "<html data-demo-only ", 1)
        if page.name == "index.html":
            text = text.replace("</head>", SHARE + "</head>", 1)
        page.write_text(text, encoding="utf-8")
    print(f"{len(pages)} páginas en {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
