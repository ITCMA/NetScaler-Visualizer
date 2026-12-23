"""Builds the self-contained offline HTML report (no external resources, no network)."""
from __future__ import annotations

import html as _html
import json
from pathlib import Path

from .project import Project

ASSETS = Path(__file__).parent / "assets"


def read_asset(p: str) -> str:
    return (ASSETS / p).read_text(encoding="utf-8")


def _js(s: str) -> str:
    return s.replace("</script", "<\\/script")


def to_json(obj) -> str:
    s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return s.replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def load_i18n() -> dict[str, dict[str, str]]:
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted((ASSETS / "i18n").glob("*.json"))}


def render(project: Project, title: str = "NetScaler Visualizer", debug: bool = False) -> str:
    html = read_asset("template.html").replace("<title>NetScaler Visualizer</title>", f"<title>{_html.escape(title)}</title>")
    # Daten/Skripte zuletzt einsetzen (enthalten beliebige Zeichen)
    for key, val in (("/*__CSS__*/", read_asset("style.css")),
                     ("/*__CYTOSCAPE__*/", _js(read_asset("vendor/cytoscape.min.js"))),
                     ("/*__DAGRE__*/", _js(read_asset("vendor/dagre.min.js"))),
                     ("/*__CYDAGRE__*/", _js(read_asset("vendor/cytoscape-dagre.js"))),
                     ("/*__APP__*/", _js(read_asset("app.js").replace("/*__EXPORT__*/", read_asset("export.js")).replace("/*__LINKS__*/", read_asset("links.js")).replace("/*__NFACTOR__*/", read_asset("nfactor.js")).replace("/*__GATEWAY__*/", read_asset("gateway.js")).replace("/*__CLEANUP__*/", read_asset("cleanup.js")).replace("/*__CONFIGVIEW__*/", read_asset("configview.js").replace("/*__SYNTAX__*/", read_asset("syntax.js"))).replace("/*__DEBUG__*/", read_asset("debug.js")))),
                     ("/*__I18N__*/", to_json(load_i18n())),
                     ("/*__DATA__*/", to_json(project.to_dict()))):
        html = html.replace(key, val, 1)
    html = html.replace("/*__DBG__*/", "true" if debug else "false", 1)
    return html


def write(project: Project, out: str | Path, title: str = "NetScaler Visualizer", debug: bool = False) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(project, title, debug), encoding="utf-8")
    return out
