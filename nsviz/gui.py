"""Local web GUI: ``python -m nsviz gui``.

A small HTTP server (Python standard library only) that listens on 127.0.0.1 and lets you pick config files, set the
options and create the report in a browser window. Nothing leaves the computer: the server is bound to the loopback
interface, every request needs a random token, the Host header is checked and uploads live in a temporary folder that is
removed on exit. No telemetry, no external requests.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__, linking, report, tray
from .parser import Config, decode_config
from .project import CONF_SUFFIX, Project
from .restore import Unresolved

ASSET = Path(__file__).parent / "assets" / "gui.html"
MAX_UPLOAD = 100 * 1024 * 1024  # per file; ns.conf files are small, this only protects against mistakes
MAX_JSON = 2 * 1024 * 1024


def _safe_name(name: str) -> str:
    base = Path(name.replace("\\", "/")).name
    base = re.sub(r"[^\w.\- ]", "_", base).strip(". ") or "config"
    return base[:120]


def _header_value(value: str) -> str:
    """Header values never contain line breaks or control characters (no response splitting)."""
    v = str(value).replace("\r", "").replace("\n", "")
    if any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in v):
        raise ValueError("invalid header value")
    return v


def _looks_like_conf(p: Path) -> bool:
    return p.is_file() and (p.suffix.lower() in CONF_SUFFIX or "ns.conf" in p.name.lower())


class State:
    def __init__(self, debug: bool = False, allow_roots: tuple[str, ...] = ()) -> None:
        self.debug = debug
        # folders from which "add by path" may read: home, the start folder and anything given with --allow-root
        self.roots = sorted({os.path.realpath(os.path.expanduser(r)) for r in ("~", os.getcwd(), *allow_roots)})
        self.token = secrets.token_urlsafe(24)
        self.dir = Path(tempfile.mkdtemp(prefix="nsviz-gui-"))
        self.paths: dict[str, Path] = {}      # display name -> file (uploads and referenced local paths)
        self.extra: dict[str, Path] = {}      # hosts / map files
        self.reports: dict[str, str] = {}
        self.anon: dict[str, dict] = {}       # id -> {"files": [(name, text)], "map": dict, "offer": bool}
        self.restored: dict[str, tuple] = {}  # id -> (name of the returned file, restore.Result)
        self.lock = threading.Lock()
        self.server: ThreadingHTTPServer | None = None

    def add_upload(self, kind: str, name: str, data: bytes) -> str:
        name = _safe_name(name)
        folder = self.dir / kind
        folder.mkdir(exist_ok=True)
        base = target = folder / name
        i = 2
        while target.exists() or (kind == "conf" and target.name in self.paths):  # also names of files added by path
            target = folder / f"{base.stem}_{i}{base.suffix}"
            i += 1
        target.write_bytes(data)
        with self.lock:
            (self.paths if kind == "conf" else self.extra)[target.name if kind == "conf" else kind] = target
        return target.name

    def _inside(self, real: str) -> bool:
        return any(real == r or real.startswith(r.rstrip(os.sep) + os.sep) for r in self.roots)

    def local_path(self, raw: str) -> list[Path]:
        """Resolve a user-typed path, accept it only below an allowed folder (files elsewhere: upload them) and return the
        config files it stands for: the file itself, or the ns.conf-like files found in the folder. Entries whose real
        location (symlink target) lies outside the allowed folders are skipped."""
        real = os.path.realpath(os.path.expanduser(raw.strip().strip('"')))
        if not self._inside(real):
            raise ValueError("path outside the allowed folders (home, start folder, --allow-root)")
        if os.path.isfile(real):
            return [Path(real)]
        if not os.path.isdir(real):
            raise ValueError("path not found")
        return sorted(f for f in Path(real).rglob("*") if _looks_like_conf(f) and self._inside(os.path.realpath(f)))

    def reset(self) -> None:
        """Forget files, extras and reports (the page starts from scratch); uploads are removed from the temp folder."""
        with self.lock:
            self.paths.clear()
            self.extra.clear()
            self.reports.clear()
            self.anon.clear()
            self.restored.clear()
        for sub in ("conf", "hosts", "map", "rules", "returned", "anonmap"):
            shutil.rmtree(self.dir / sub, ignore_errors=True)

    def describe(self) -> list[dict]:
        out = []
        for name, p in sorted(self.paths.items()):
            info = {"name": name, "source": "upload" if self.dir in p.parents else "path", "ok": True}
            try:
                cfg = Config.parse_file(p)
                info.update(host=cfg.hostname or "", version=cfg.version or "", statements=len(cfg.statements),
                            ns_conf=any(st.verb in ("add", "set", "bind", "enable") for st in cfg.statements))
                hn = cfg.get("ha node", "0")
                info["nsip"] = cfg.nsip or ""
                info["hastatus"] = ((hn.opt("hastatus") if hn else "") or "").upper()
            except Exception as e:  # noqa: BLE001 - show the reason instead of failing the whole list
                info.update(ok=False, error=str(e)[:200])
            out.append(info)
        return out

    def anonymize(self, opts: dict) -> dict:
        from . import anonymize as an
        names = [n for n in opts.get("files", list(self.paths)) if n in self.paths]
        if not names:
            raise ValueError("no config files selected")
        options = {k: bool(v) for k, v in (opts.get("options") or {}).items() if k in an.OPTIONS}
        items = [(n, decode_config(self.paths[n].read_bytes())) for n in names]
        out, st, a = an.anonymize_texts(items, options)
        rid = secrets.token_urlsafe(8)
        self.anon[rid] = {"files": out, "map": an.mapping(a), "offer": bool(opts.get("map"))}
        return {"id": rid, "files": [n for n, _ in out], "stats": st}

    def restore(self, opts: dict) -> dict:
        """Turn a returned file (uploaded or pasted) back. The mapping comes from the chosen table, from an anonymization in
        this session, or is calculated again from the loaded originals."""
        from . import anonymize as an
        from . import restore as rs
        items = [(n, decode_config(self.paths[n].read_bytes())) for n in opts.get("files", list(self.paths)) if n in self.paths]
        if not items:
            raise ValueError("no config files selected")
        text = str(opts.get("text") or "")
        name = "pasted.conf"
        if not text.strip():
            if "returned" not in self.extra:
                raise ValueError("no returned file selected")
            name, text = self.extra["returned"].name, decode_config(self.extra["returned"].read_bytes())
        restorer = None
        if "anonmap" in self.extra:
            restorer = rs.Restorer(rs.load_key(self.extra["anonmap"].read_text(encoding="utf-8")), items)
        else:
            for a in reversed(list(self.anon.values())):
                try:
                    restorer = rs.Restorer(a["map"], items)
                    break
                except ValueError:  # made from other files
                    continue
        if restorer is None:
            options = {k: bool(v) for k, v in (opts.get("options") or {}).items() if k in an.OPTIONS}
            restorer = rs.Restorer(rs.make_key(items, options), items)
        res = restorer.restore(text, name)
        rid = secrets.token_urlsafe(8)
        self.restored[rid] = (name, res)
        return {"id": rid, "source": res.source, "full": res.full, "counts": res.counts(),
                "warnings": [{"en": rs.WARNINGS[w][0], "de": rs.WARNINGS[w][1]} for w in res.warnings]}

    def decide(self, rid: str, opts: dict) -> dict:
        """Decision for one place in the editor view of a restored config."""
        res = self.restored[rid][1]
        n = opts.get("row")
        if not isinstance(n, int) or not 0 <= n < len(res.rows):
            raise ValueError("row")
        with self.lock:
            res.decide(n, str(opts.get("action")), str(opts.get("text") or ""), opts.get("force") is True)
        view = res.view("de" if opts.get("lang") == "de" else "en")
        return {k: view[k] for k in ("counts", "saved", "lines", "rows")}

    def analyze(self, opts: dict) -> dict:
        names = [n for n in opts.get("files", list(self.paths)) if n in self.paths]
        files = [self.paths[n] for n in names]
        if not files:
            raise ValueError("no config files selected")
        pairs = [tuple(x[:2]) for x in opts.get("ha", []) if isinstance(x, list) and len(x) >= 2]
        roles = {k: v for k, v in (opts.get("roles") or {}).items() if v in ("primary", "secondary")}
        lm = None
        if "map" in self.extra:
            lm = linking.load_map(str(self.extra["map"]))
        if "hosts" in self.extra:
            lm = lm or {"format": linking.MAP_FORMAT, "version": linking.MAP_VERSION, "links": []}
            lm.setdefault("hosts", {}).update(linking.load_hosts(str(self.extra["hosts"])))
        rc = None
        if "rules" in self.extra:
            from . import ruleconfig
            rc = ruleconfig.load(str(self.extra["rules"]))
        proj = Project.load([str(f) for f in files], pairs, roles, redact=bool(opts.get("redact", True)), link_map=lm, rule_config=rc,
                            names=names)
        title = str(opts.get("title") or "NetScaler Visualizer")[:120]
        html = report.render(proj, title, debug=self.debug)
        rid = secrets.token_urlsafe(8)
        self.reports[rid] = html
        d = proj.to_dict()
        sev = {}
        for f in proj.findings:
            sev[f.severity] = sev.get(f.severity, 0) + 1
        return {"id": rid, "devices": len(proj.devices), "groups": len(proj.groups), "objects": len(d["nodes"]), "relations": len(d["edges"]),
                "findings": sev, "notes": [n.get("en", "") for n in proj.notes], "bytes": len(html)}


def make_handler(st: State, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class H(BaseHTTPRequestHandler):
        server_version = "nsviz-gui"

        def log_message(self, *a):  # keep the terminal quiet (no file names in logs)
            pass

        # -- helpers
        def _ok(self) -> bool:
            if self.headers.get("Host", "") not in allowed_hosts:
                self.send_error(403, "bad host")
                return False
            q = parse_qs(urlparse(self.path).query)
            tok = self.headers.get("X-Token") or (q.get("t") or [""])[0]
            if not secrets.compare_digest(tok, st.token):
                self.send_error(403, "token")
                return False
            return True

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", _header_value(ctype))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(_header_value(k), _header_value(v))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code: int = 200) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _body(self, limit: int) -> bytes:
            n = int(self.headers.get("Content-Length") or 0)
            if n > limit:
                raise ValueError("too large")
            return self.rfile.read(n)

        # -- routes
        def do_GET(self):  # noqa: N802
            if not self._ok():
                return
            u = urlparse(self.path)
            if u.path == "/":
                html = ASSET.read_text(encoding="utf-8").replace("__TOKEN__", st.token).replace("__VERSION__", __version__)
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8",
                           {"Content-Security-Policy": "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'", "Referrer-Policy": "no-referrer"})
            elif u.path == "/api/files":
                self._json({"files": st.describe(), "extra": sorted(st.extra)})
            elif u.path == "/api/anon-options":
                from .anonymize import DEFAULT_OPTIONS, OPTIONS
                self._json({"options": [{"key": k, "en": v[0], "de": v[1], "fixed": k == "secrets", "on": DEFAULT_OPTIONS[k]} for k, v in OPTIONS.items()]})
            elif u.path.startswith("/anon/"):
                parts = u.path.split("/")  # /anon/<id>/<index|zip|map>
                res = st.anon.get(parts[2]) if len(parts) > 3 else None
                if res is None:
                    self.send_error(404)
                    return
                what = parts[3]
                if what == "zip":
                    import io
                    import zipfile
                    buf = io.BytesIO()
                    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                        for n, t in res["files"]:
                            z.writestr(n, t)
                    self._send(200, buf.getvalue(), "application/zip", {"Content-Disposition": 'attachment; filename="anonymized-configs.zip"'})
                elif what == "map" and res["offer"]:
                    self._send(200, json.dumps(res["map"], ensure_ascii=False, indent=1).encode("utf-8"), "application/json",
                               {"Content-Disposition": 'attachment; filename="anonymization-map-KEEP-PRIVATE.json"'})
                elif what.isdigit() and int(what) < len(res["files"]):
                    n, t = res["files"][int(what)]
                    self._send(200, t.encode("utf-8"), "text/plain; charset=utf-8", {"Content-Disposition": f'attachment; filename="{n}"'})
                else:
                    self.send_error(404)
            elif u.path.startswith("/restore/"):
                from . import restore as rs
                parts = u.path.split("/")  # /restore/<id>/<view|status|restored|changes>
                got = st.restored.get(parts[2]) if len(parts) > 3 else None
                what = parts[3] if got else ""
                if what == "view":
                    lang = "de" if (parse_qs(u.query).get("lang") or [""])[0] == "de" else "en"
                    html = rs.page(got[1], lang, f"/api/restore/{parts[2]}?t={st.token}")
                    self._send(200, html.encode("utf-8"), "text/html; charset=utf-8",
                               {"Content-Security-Policy": "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'", "Referrer-Policy": "no-referrer"})
                    return
                if what == "status":
                    self._json({"counts": got[1].counts(), "saved": got[1].saved})
                    return
                text = {"restored": got[1].restored, "changes": got[1].batch}[what]() if what in ("restored", "changes") else None
                if text is None:
                    self.send_error(404)
                    return
                got[1].saved = True
                self._send(200, text.encode("utf-8"), "text/plain; charset=utf-8", {"Content-Disposition": f'attachment; filename="{what}-KEEP-PRIVATE.conf"'})
            elif u.path.startswith("/report/"):
                rid = u.path.split("/")[2]
                html = st.reports.get(rid)
                if html is None:
                    self.send_error(404)
                    return
                extra = {"Content-Disposition": 'attachment; filename="netscaler-report.html"'} if u.path.endswith("/download") else {}
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", extra)
            else:
                self.send_error(404)

        def do_POST(self):  # noqa: N802
            if not self._ok():
                return
            u = urlparse(self.path)
            q = parse_qs(u.query)
            try:
                if u.path == "/api/upload":
                    kind = (q.get("kind") or ["conf"])[0]
                    if kind not in ("conf", "hosts", "map", "rules", "returned", "anonmap"):
                        raise ValueError("kind")
                    name = st.add_upload(kind, (q.get("name") or ["config"])[0], self._body(MAX_UPLOAD))
                    self._json({"name": name})
                elif u.path == "/api/addpath":
                    found = st.local_path(json.loads(self._body(MAX_JSON)).get("path") or "")
                    names = []
                    for f in found:
                        n, i = f.name, 2
                        while n in st.paths and st.paths[n] != f:
                            n, i = f"{f.stem}_{i}{f.suffix}", i + 1
                        st.paths[n] = f
                        names.append(n)
                    self._json({"added": names})
                elif u.path == "/api/remove":
                    st.paths.pop(json.loads(self._body(MAX_JSON)).get("name", ""), None)
                    self._json({"ok": True})
                elif u.path == "/api/clear-extra":
                    st.extra.pop(json.loads(self._body(MAX_JSON)).get("kind", ""), None)
                    self._json({"ok": True})
                elif u.path == "/api/anonymize":
                    self._json(st.anonymize(json.loads(self._body(MAX_JSON) or b"{}")))
                elif u.path == "/api/restore":
                    self._json(st.restore(json.loads(self._body(MAX_UPLOAD) or b"{}")))
                elif u.path.startswith("/api/restore/"):
                    self._json(st.decide(u.path.split("/")[3], json.loads(self._body(MAX_JSON) or b"{}")))
                elif u.path == "/api/analyze":
                    self._json(st.analyze(json.loads(self._body(MAX_JSON) or b"{}")))
                elif u.path == "/api/reset":
                    st.reset()
                    self._json({"ok": True})
                elif u.path == "/api/shutdown":
                    self._json({"ok": True})
                    threading.Thread(target=st.server.shutdown, daemon=True).start()
                else:
                    self.send_error(404)
            except Unresolved as e:
                self._json({"error": str(e), "unresolved": str(e)}, 409)
            except (ValueError, FileNotFoundError, KeyError, json.JSONDecodeError) as e:
                self._json({"error": str(e)}, 400)

    return H


def _say(text: str) -> None:
    """Console output; skipped when there is no console (packaged app started by double-click)."""
    try:
        if sys.stdout is not None:
            print(text, flush=True)
    except (OSError, ValueError):
        pass


def _instance_file() -> Path:
    """Where a running GUI with menu bar item leaves its port and token, so that a second start can reuse it (user only)."""
    base = Path.home() / "Library" / "Application Support" / "nsviz" if sys.platform == "darwin" else Path.home() / ".nsviz"
    return base / "instance.json"


def _write_instance(path: Path, port: int, token: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"port": port, "token": token, "pid": os.getpid()}, f)
    os.replace(tmp, path)


def _remove_instance(path: Path, token: str) -> None:
    """Remove the file only if it still belongs to this instance."""
    try:
        if json.loads(path.read_text(encoding="utf-8")).get("token") == token:
            path.unlink()
    except (OSError, ValueError):
        pass


def _find_running(path: Path) -> str | None:
    """URL of an already running GUI, or None. The instance file is only trusted after the server answered a request that
    needs the token; a stale file (crash, reused port) is removed."""
    try:
        info = json.loads(path.read_text(encoding="utf-8"))
        port, token = int(info["port"]), str(info["token"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)  # no proxy: http.client talks to the port directly
        conn.request("GET", "/api/files", headers={"X-Token": token})
        ok = conn.getresponse().status == 200
        conn.close()
    except (OSError, http.client.HTTPException):
        ok = False
    if not ok:
        try:
            path.unlink()
        except OSError:
            pass
        return None
    return f"http://127.0.0.1:{port}/?t={token}"


def serve(port: int = 0, open_browser: bool = True, debug: bool = False, allow_roots: tuple[str, ...] = (),
          use_tray: bool = True, instance_file: Path | None = None) -> int:
    use_tray = use_tray and tray.available()
    inst = (instance_file or _instance_file()) if use_tray else None
    if inst is not None:
        running = _find_running(inst)
        if running:  # second start: do not start another server, only show the window of the running one
            _say("nsviz is already running (see the menu bar item); opening its window.")
            if open_browser:
                webbrowser.open(running)
            return 0
    st = State(debug=debug, allow_roots=allow_roots)
    # the handler needs the real port for the Host check; bind first
    srv = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
    real = srv.server_address[1]
    srv.RequestHandlerClass = make_handler(st, real)
    st.server = srv
    url = f"http://127.0.0.1:{real}/?t={st.token}"
    _say(f"nsviz GUI: {url}")
    if use_tray:
        _say("Listening on this computer only (127.0.0.1). Close with the menu bar item, Ctrl+C or the button in the page.")
    else:
        _say("Listening on this computer only (127.0.0.1). Close with Ctrl+C or the button in the page.")

    def cleanup() -> None:
        srv.server_close()
        shutil.rmtree(st.dir, ignore_errors=True)
        if inst is not None:
            _remove_instance(inst, st.token)

    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    if use_tray:
        # the menu bar item needs the main thread, the server runs in a thread of its own
        _write_instance(inst, real, st.token)
        quitting = threading.Event()

        def on_quit() -> None:
            quitting.set()
            srv.shutdown()
            cleanup()

        bar = tray.MenuBar(__version__, real, lambda: webbrowser.open(url), on_quit, tray.system_language())

        def run_server() -> None:
            srv.serve_forever()
            if not quitting.is_set():  # stopped by the button in the page: end the menu bar item as well
                bar.stop()

        threading.Thread(target=run_server, daemon=True).start()
        try:
            bar.run()
        finally:
            if not quitting.is_set():
                on_quit()
        return 0
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        cleanup()
    return 0
