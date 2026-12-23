"""Command line: ``python -m nsviz analyze <files|folders> -o report.html``."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from . import __version__, report
from .project import _code_id
from .project import Project
from .rules import RULES, SEVERITIES, CATEGORIES, load_builtin_rules


_MD = {
    "en": {
        "title": "# Check rules", "cats": {"misconfig": "Misconfiguration", "best-practice": "Best practice", "compliance": "Compliance (BSI / vendor guidance)"},
        "intro": ["Generated with `python -m nsviz rules --markdown`. Every rule has a severity, a category and a **confidence** "
                  "(`certain` = derivable from the config alone, `likely` = common assumption, `heuristic` = approximation, please verify case by case).",
                  "> References to BSI modules and the vendor secure deployment guidance name the module or topic, **not** individual "
                  "requirement IDs. The mapping is a technical classification and must be checked against the current edition before use in an audit."],
        "sev": "Severity", "conf": "Confidence", "why": "Rationale", "fix": "Remediation", "src": "Sources"},
    "de": {
        "title": "# Prüfregeln", "cats": {"misconfig": "Fehlkonfiguration", "best-practice": "Best Practice", "compliance": "Compliance (BSI / Herstellervorgaben)"},
        "intro": ["Automatisch erzeugt mit `python -m nsviz rules --markdown --lang de`. Jede Regel hat Schweregrad, Kategorie und eine "
                  "**Sicherheit der Aussage** (`certain` = eindeutig aus der Config ableitbar, `likely` = übliche Annahme, "
                  "`heuristic` = Näherung, bitte im Einzelfall prüfen).",
                  "> Die Verweise auf BSI-Bausteine und die Secure-Deployment-Hinweise des Herstellers nennen den Baustein bzw. das Thema, "
                  "**nicht** einzelne Anforderungs-IDs. Das Mapping ist als fachliche Einordnung gedacht und sollte vor Verwendung in einem Audit "
                  "gegen die jeweils aktuelle Fassung geprüft werden."],
        "sev": "Schweregrad", "conf": "Sicherheit der Aussage", "why": "Begründung", "fix": "Behebung", "src": "Quellen"},
}


def _load_rules() -> None:
    load_builtin_rules()
    import importlib
    importlib.import_module("nsviz.project")  # registers project-level rules


def _rules_markdown(lang: str = "en") -> str:
    _load_rules()
    m = _MD[lang]
    out = [m["title"], ""]
    for line in m["intro"]:
        out += [line, ""]
    for cat in CATEGORIES:
        rs = [r for r in RULES.values() if r.category == cat]
        out += [f"## {m['cats'][cat]}", ""]
        for r in sorted(rs, key=lambda r: (SEVERITIES.index(r.severity), r.id)):
            t = r.text(lang)
            out += [f"### {r.id} – {t['title']}", "",
                    f"- **{m['sev']}:** {r.severity} · **{m['conf']}:** {r.confidence}",
                    f"- **{m['why']}:** {t['rationale']}", f"- **{m['fix']}:** {t['remediation']}",
                    f"- **{m['src']}:** {'; '.join(r.refs) if r.refs else '–'}", ""]
    return "\n".join(out)


def _anon_options(args) -> dict | None:
    """Options for the anonymizer from --keep and --remove; None after an error message."""
    from .anonymize import OPTIONAL
    keep = {k.strip() for k in args.keep.split(",") if k.strip()}
    remove = {k.strip() for k in args.remove.split(",") if k.strip()}
    bad = sorted(remove - set(OPTIONAL))
    if bad:
        print(f"Error: unknown category for --remove: {', '.join(bad)} (allowed: {', '.join(OPTIONAL)})", file=sys.stderr)
        return None
    opts = {k: False for k in keep if k != "secrets" and k not in OPTIONAL}
    opts.update({k: True for k in remove})
    return opts


def _restore(args) -> int:
    from . import restore
    from .anonymize import read_configs
    from .parser import decode_config
    opts = _anon_options(args)
    if opts is None:
        return 2
    try:
        originals = read_configs(args.original)
        key = restore.load_key(Path(args.map_file).read_text(encoding="utf-8")) if args.map_file else \
            restore.make_key(originals, opts, args.keep_literals)
        rs = restore.Restorer(key, originals)
        results = [(Path(f).name, rs.restore(decode_config(Path(f).read_bytes()), Path(f).name)) for f in args.returned]
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    check = 0
    for name, text in restore.outputs(results, args.lang):
        restore.write_private(Path(args.output) / name, text)
    for name, r in results:
        c = r.counts()
        check += c["check"]
        print(f"{name}: {'complete config' if r.full else 'single commands'} for {r.source}; {c['unchanged']} unchanged, {c['changed']} changed, "
              f"{c['added']} new, {c['removed']} missing; to check: {c['check']}")
        for x in r.warnings:
            print("  Warning: " + restore.WARNINGS[x][1 if args.lang == "de" else 0])
    print(f"Written to {args.output}. The files contain customer data and secrets: keep them private, review the changes and test them before use.")
    return 3 if check else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nsviz", description="Read, check and visualize NetScaler ns.conf files as an offline HTML report")
    ap.add_argument("--version", action="version", version=f"nsviz {__version__} (code {_code_id()})")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="Analyze configs and write an HTML report")
    a.add_argument("paths", nargs="+", help="ns.conf files or folders")
    a.add_argument("-o", "--output", default="netscaler-report.html")
    a.add_argument("--ha", action="append", default=[], metavar="A,B", help="treat two files/device names as an HA pair (repeatable)")
    a.add_argument("--role", action="append", default=[], metavar="FILE=primary|secondary")
    a.add_argument("--no-redact", action="store_true", help="do NOT mask passwords/keys in the embedded config lines")
    a.add_argument("--debug", action="store_true", help="show the debug tools (bug button) in the report; off by default, also reachable with #debug in the URL")
    a.add_argument("--json", metavar="FILE", help="also write the complete result as JSON")
    a.add_argument("--csv", metavar="FILE", help="write findings as CSV (Excel, semicolon-separated)")
    a.add_argument("--fail-on", choices=SEVERITIES, help="exit code 2 if findings of this severity or higher exist (CI)")
    a.add_argument("--title", default="NetScaler Visualizer")
    a.add_argument("--rules", metavar="FILE", help="rule configuration (JSON): disable rules, change severities, record accepted risks")
    a.add_argument("--map", metavar="FILE", help="link map (JSON) with confirmed/rejected cross-device links; save it from the report")
    a.add_argument("--hosts", metavar="FILE", help="FQDN->IP list (hosts format or CSV) used to suggest cross-device links")
    z = sub.add_parser("anonymize", help="write anonymized copies of configs (names, IPs, hosts, secrets, text)")
    z.add_argument("paths", nargs="+", help="ns.conf files or folders")
    z.add_argument("-o", "--output", required=True, help="output folder (created; must not be inside a git repository you push)")
    z.add_argument("--keep-literals", action="store_true", help="keep string literals in expressions (only hosts/IPs/names are replaced)")
    z.add_argument("--map-file", metavar="FILE", help="also write the reverse mapping (as sensitive as the input!)")
    z.add_argument("--keep", default="", metavar="CATS", help="comma-separated categories NOT to anonymize: names,users,hostnames,ips,fqdns,urls,text,literals,files (secrets are always removed)")
    z.add_argument("--remove", default="", metavar="CATS", help="comma-separated optional data to remove (off by default): comments,timezone,location")
    w = sub.add_parser("restore", help="turn a changed anonymized config (or a few commands) back into the original names, addresses and secrets")
    w.add_argument("returned", nargs="+", help="file(s) that came back from support or an AI tool")
    w.add_argument("--original", nargs="+", required=True, metavar="PATH", help="the original ns.conf files or folders that were anonymized")
    w.add_argument("-o", "--output", required=True, help="output folder (created; the results contain customer data and secrets)")
    w.add_argument("--map-file", metavar="FILE", help="mapping table written by 'anonymize --map-file' (recommended; otherwise it is calculated "
                   "again from the same originals and the same --keep/--remove/--keep-literals)")
    w.add_argument("--keep", default="", metavar="CATS", help="as used for anonymize (only without --map-file)")
    w.add_argument("--remove", default="", metavar="CATS", help="as used for anonymize (only without --map-file)")
    w.add_argument("--keep-literals", action="store_true", help="as used for anonymize (only without --map-file)")
    w.add_argument("--lang", choices=["en", "de"], default="en", help="language of the review texts")
    c = sub.add_parser("compare", help="compare two configuration states (before/after) and list added, removed and changed objects")
    c.add_argument("old", help="ns.conf file or folder: state before the change")
    c.add_argument("new", help="ns.conf file or folder: state after the change")
    c.add_argument("-o", "--output", default="netscaler-compare.html")
    c.add_argument("--lang", choices=["en", "de"], default="en")
    c.add_argument("--json", metavar="FILE", help="also write the result as JSON")
    g = sub.add_parser("gui", help="open the local web GUI (127.0.0.1 only) to pick configs and create the report")
    g.add_argument("--port", type=int, default=0, help="port (default: a free one)")
    g.add_argument("--no-browser", action="store_true", help="only print the URL")
    g.add_argument("--no-tray", action="store_true", help="macOS: no menu bar item (close with Ctrl+C or the button in the page)")
    g.add_argument("--debug", action="store_true", help="show the debug tools in generated reports; off by default")
    g.add_argument("--allow-root", action="append", default=[], metavar="DIR", help="additional folder the GUI may read by typed path (repeatable; default: home and start folder; other files can be uploaded)")
    d = sub.add_parser("resolve", help="OPTIONAL: resolve the FQDNs found in the configs by DNS and write a hosts file (queries a DNS server!)")
    d.add_argument("paths", nargs="+", help="ns.conf files or folders")
    d.add_argument("-o", "--output", help="write the hosts file here (default: print)")
    d.add_argument("--server", default="", metavar="IP[:PORT]", help="DNS server to ask (default: the system resolver)")
    d.add_argument("--list", action="store_true", help="only list the names that would be asked, query nothing")
    d.add_argument("--yes", action="store_true", help="do not ask for confirmation (for scripts)")
    r = sub.add_parser("rules", help="list check rules")
    r.add_argument("--markdown", action="store_true")
    r.add_argument("--lang", choices=["en", "de"], default="en")
    a.add_argument("--lang", choices=["en", "de"], default="en", help="language of CSV texts and console output")
    if argv is None and len(sys.argv) == 1 and getattr(sys, "frozen", False):
        argv = ["gui"]  # double-click on the packaged app opens the GUI
    args = ap.parse_args(argv)

    if args.cmd == "gui":
        from .gui import serve
        return serve(args.port, not args.no_browser, debug=args.debug, allow_roots=tuple(args.allow_root), use_tray=not args.no_tray)

    if args.cmd == "anonymize":
        from .anonymize import anonymize_paths
        opts = _anon_options(args)
        if opts is None:
            return 2
        st = anonymize_paths(args.paths, args.output, args.keep_literals, args.map_file, opts)
        print(f"{st['files']} config(s) written to {args.output}; statements {st['statements_in']} -> {st['statements_out']}; "
              f"{st['names']} names, {st['ips']} subnets, {st['hosts']} hosts/e-mails replaced; possible leftovers to review: {st['leaks']}")
        print("Structure check (objects and connections unchanged): " + ("OK" if st["structure_ok"] else "DIFFERENCES: " + "; ".join(x for d in st["structure_diffs"] for x in d)))
        for r in st["review"][:50]:
            print(f"  please check: {r['file']} line {r['line']}")
        print("Review the result manually before using it outside the private folder.")
        return 0 if st["statements_in"] == st["statements_out"] and st["structure_ok"] else 3

    if args.cmd == "restore":
        return _restore(args)

    if args.cmd == "compare":
        import json as _json
        from . import compare as cmp
        try:
            old, new = Project.load([args.old]), Project.load([args.new])
        except (FileNotFoundError, ValueError) as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        res = cmp.compare(old, new)
        out = cmp.write(res, args.output, Path(args.old).name, Path(args.new).name, args.lang)
        if args.json:
            Path(args.json).write_text(_json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
        s = cmp.summary(res)
        print(f"Objects: {s.get('added', 0)} added, {s.get('removed', 0)} removed, {s.get('changed', 0)} changed; "
              f"findings: {s.get('new_findings', 0)} new, {s.get('resolved_findings', 0)} resolved")
        print(f"Report: {out}")
        return 0

    if args.cmd == "resolve":
        from . import linking
        try:
            proj = Project.load(args.paths)
        except FileNotFoundError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        names = linking.fqdns(proj)
        print(f"{len(names)} name(s) from the configs:")
        for nm in names:
            print("  " + nm)
        if args.list or not names:
            return 0
        print(f"\nThese names would be sent to: {args.server or 'the system DNS resolver of this computer (which server that is depends on your OS/network)'}")
        print("Customer host names then leave this computer; the DNS server and anything on the path can see them.")
        if not args.yes and input("Type 'yes' to query: ").strip().lower() != "yes":
            print("Aborted, nothing was sent.")
            return 0
        res = linking.resolve_names(names, args.server)
        text = "# resolved by nsviz resolve (explicit user request)\n" + "".join(f"{ip}\t{nm}\n" for nm, ip in sorted(res.items()))
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            print(f"{len(res)} of {len(names)} resolved -> {args.output}  (contains customer names: keep it private)")
        else:
            print(text)
        return 0

    if args.cmd == "rules":
        if args.markdown:
            print(_rules_markdown(args.lang))
        else:
            _load_rules()
            for rule in sorted(RULES.values(), key=lambda x: x.id):
                print(f"{rule.id:10} {rule.severity:9} {rule.category:14} {rule.text(args.lang)['title']}")
        return 0

    pairs = [tuple(x.split(",", 1)) for x in args.ha if "," in x]
    roles = dict(x.split("=", 1) for x in args.role if "=" in x)
    try:
        from . import linking
        lm = linking.load_map(args.map) if args.map else None
        if args.hosts:
            lm = lm or {"format": linking.MAP_FORMAT, "version": linking.MAP_VERSION, "links": []}
            lm.setdefault("hosts", {}).update(linking.load_hosts(args.hosts))
        rc = None
        if args.rules:
            from . import ruleconfig
            rc = ruleconfig.load(args.rules)
        proj = Project.load(args.paths, pairs, roles, redact=not args.no_redact, link_map=lm, rule_config=rc)
    except (FileNotFoundError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    out = report.write(proj, args.output, args.title, debug=args.debug)
    d = proj.to_dict()
    sev = {s: sum(1 for f in proj.findings if f.severity == s) for s in SEVERITIES}
    L = args.lang
    if L == "de":
        print(f"{len(proj.devices)} Gerät(e), {len(proj.groups)} Gruppe(n), {len(d['nodes'])} Objekte, {len(d['edges'])} Beziehungen")
        print("Befunde: " + ", ".join(f"{k}={v}" for k, v in sev.items()))
    else:
        print(f"{len(proj.devices)} device(s), {len(proj.groups)} group(s), {len(d['nodes'])} objects, {len(d['edges'])} relations")
        print("Findings: " + ", ".join(f"{k}={v}" for k, v in sev.items()))
    for n in proj.notes:
        print("Hinweis:" if L == "de" else "Note:", n.get(L) or n["en"])
    print("Report:", out)
    if args.json:
        Path(args.json).write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
    if args.csv:
        head = {"en": ["Severity", "Rule", "Title", "Category", "Finding", "Devices", "File", "Line", "Object"],
                "de": ["Schwere", "Regel", "Titel", "Kategorie", "Befund", "Geräte", "Datei", "Zeile", "Objekt"]}[L]
        with open(args.csv, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh, delimiter=";")
            w.writerow(head)
            for f in proj.findings:
                r = RULES.get(f.rule_id)
                w.writerow([f.severity, f.rule_id, r.text(L)["title"] if r else "", _MD[L]["cats"].get(r.category, "") if r else "",
                            f.msgs.get(L) or f.msgs["en"], " + ".join(f.devices), f.file, f.line, f"{f.etype} {f.name}".strip()])
    if args.fail_on:
        lim = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) <= lim for f in proj.findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
