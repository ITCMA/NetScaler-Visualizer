"""Logic checks (LOG-nnn): configurations that load and run but contradict themselves or are redundant.

Typical cases: the same thing bound globally and on a vServer, a setting that another setting switches off, a binding
that can never take effect. Where the vendor behaviour is an assumption, the rule is marked ``heuristic``/``likely``.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from . import rule

# global bind point -> policy types that can be bound there and on a vServer
GLOBAL_FAMILIES = {
    "rewrite global": ("rewrite policy",),
    "responder global": ("responder policy",),
    "cache global": ("cache policy",),
    "cmp global": ("cmp policy",),
    "vpn global": ("vpn sessionpolicy",),
}
VSERVER_TYPES = ("lb vserver", "cs vserver", "vpn vserver")


def _policy_name(b) -> str:
    """Policy name of a binding (option form or, for global bind points of the classic form, first argument)."""
    n = b.opt("policyname") or b.opt("policy")
    if not n and b.etype.endswith(" global") and b.etype != "vpn global" and b.args:
        n = b.args[0]
    return n or ""


def _span(raw: str, pattern: str) -> str:
    """Text of the first match of ``pattern`` in the raw line (for the wavy underline in the config view)."""
    m = re.search(pattern, raw or "", re.I)
    return m.group(0) if m else ""


def _word(raw: str, word: str) -> str:
    """``word`` as a whole token of the raw line (so a short name is not found inside another word)."""
    return _span(raw, r"(?<![\w.-])" + re.escape(word) + r"(?![\w.-])")


def _net(ip: str, mask: str):
    try:
        return ipaddress.ip_network(f"{ip}/{mask}", strict=False)
    except ValueError:
        return None


def _iip(b):
    v = b.opts.get("intranetip")
    if not v:
        return None
    return _net(v[0], v[1] if len(v) > 1 else "255.255.255.255")


@rule("LOG-001", "medium", "misconfig", [], confidence="likely")
def global_and_vserver_binding(ctx):
    """Intranet IP pool or intranet application bound globally and on a gateway vServer."""
    g_ip = [(b, _iip(b)) for b in ctx.cfg.binds("vpn global") if _iip(b)]
    g_app = {b.opt("intranetapplication"): b for b in ctx.cfg.binds("vpn global") if b.opt("intranetapplication")}
    for vs in ctx.ents("vpn vserver"):
        for b in ctx.cfg.binds("vpn vserver", vs.name):
            n = _iip(b)
            if n:
                for gb, gn in g_ip:
                    if gn.overlaps(n):
                        yield ctx.finding("LOG-001", vs, line=b.line, evidence=[gb.raw, b.raw],
                                          span=_span(b.raw, r"-intranetIP\s+\S+(\s+\S+)?"), gnet=str(gn), vnet=str(n))
                        break
            app = b.opt("intranetapplication")
            if app and app in g_app:
                yield ctx.finding("LOG-001.app", vs, line=b.line, evidence=[g_app[app].raw, b.raw], span=_word(b.raw, app), app=app)


@rule("LOG-002", "medium", "misconfig", [], confidence="likely")
def policy_global_and_vserver(ctx):
    """The same policy is bound at the global bind point and on a vServer (may run twice or is redundant)."""
    for gtype, ptypes in GLOBAL_FAMILIES.items():
        glob = {}
        for b in ctx.cfg.binds(gtype):
            n = _policy_name(b)
            if n and any(ctx.cfg.get(t, n) for t in ptypes):
                glob.setdefault(n, b)
        if not glob:
            continue
        for vt in VSERVER_TYPES:
            for vs in ctx.ents(vt):
                for b in ctx.cfg.binds(vt, vs.name):
                    n = _policy_name(b)
                    if n in glob:
                        yield ctx.finding("LOG-002", vs, line=b.line, evidence=[glob[n].raw, b.raw],
                                          span=_word(b.raw, n), policy=n, gtype=gtype)


@rule("LOG-003", "medium", "misconfig")
def gw_auth_off_with_policy(ctx):
    """Gateway with -authentication OFF but an authentication policy or authentication profile is bound."""
    auth_types = [t for t in ctx.cfg.entities if t.startswith("authentication ") and t.endswith("policy")]
    for e in ctx.ents("vpn vserver"):
        if (e.opt("authentication") or "ON").upper() != "OFF":
            continue
        ev = [b.raw for b in ctx.cfg.binds("vpn vserver", e.name)
              if (b.opt("policy") or b.opt("policyname")) and any(ctx.cfg.get(t, b.opt("policy") or b.opt("policyname")) for t in auth_types)]
        if ev or e.opt("authnprofile"):
            yield ctx.finding("LOG-003", e, evidence=ctx.evidence(e)[:1] + ev[:4], span=_span(e.stmts[0].raw if e.stmts else "", r"-authentication\s+OFF"))


@rule("LOG-005", "medium", "misconfig")
def monitor_bound_but_off(ctx):
    """Monitor bound to a service/service group that has -healthMonitor NO (the monitor is never used)."""
    for t in ("service", "servicegroup"):
        for e in ctx.ents(t):
            if (e.opt("healthmonitor") or "").upper() != "NO":
                continue
            mons = [b for b in ctx.cfg.binds(t, e.name) if b.opt("monitorname")]
            if mons:
                yield ctx.finding("LOG-005", e, evidence=ctx.evidence(e)[:1] + [m.raw for m in mons[:3]], span=_span(e.stmts[0].raw if e.stmts else "", r"-healthMonitor\s+NO"))


@rule("LOG-006", "low", "misconfig", [], confidence="heuristic")
def proto_port_mismatch(ctx):
    """Protocol and well-known port do not fit (SSL on 80, HTTP on 443)."""
    for t in VSERVER_TYPES:
        for e in ctx.ents(t):
            if len(e.args) < 4:
                continue
            proto, port = e.args[1].upper(), e.args[3]
            if (proto == "SSL" and port == "80") or (proto == "HTTP" and port == "443"):
                yield ctx.finding("LOG-006", e, span=_span(e.stmts[0].raw if e.stmts else "", r"\b%s\s+\S+\s+%s\b" % (proto, port)), proto=proto, port=port)


@rule("LOG-007", "low", "misconfig")
def policy_bound_twice(ctx):
    """The same policy is bound twice to one owner and bind point (with different priority the later one is dead weight)."""
    seen = defaultdict(list)
    for b in ctx.cfg.bindings:
        n = _policy_name(b)
        if not n or b.etype == "ssl vserver":
            continue
        key = (b.etype, b.owner, n, (b.opt("type") or "").upper(), b.opt("labelname") or "")
        seen[key].append(b)
    for (etype, owner, n, _t, _l), lst in seen.items():
        if len(lst) > 1:
            ent = ctx.cfg.get(etype, owner)
            yield ctx.finding("LOG-007", ent, etype=etype, name=owner or "(global)", line=lst[1].line,
                              evidence=[x.raw for x in lst[:3]], span=_word(lst[1].raw, n), policy=n)


@rule("LOG-008", "high", "misconfig", [], confidence="likely")
def clientauth_without_ca(ctx):
    """Client certificate authentication switched on, but no CA certificate bound on the vServer."""
    for vs in ctx.ssl_frontends():
        sv = ctx.cfg.get("ssl vserver", vs.name)
        prof = ctx.cfg.get("ssl profile", (sv.opt("sslprofile") if sv else None) or vs.opt("sslprofile") or "")
        on = any(x and (x.opt("clientauth") or "").upper() == "ENABLED" for x in (sv, prof))
        if on and not any("ca" in b.opts for b in ctx.cfg.binds("ssl vserver", vs.name)):
            yield ctx.finding("LOG-008", vs)


@rule("LOG-009", "high", "misconfig")
def nfactor_cycle(ctx):
    """nFactor chain leads back to a policy label it has already passed (-nextFactor cycle)."""
    nxt = defaultdict(set)
    for b in ctx.cfg.bindings:
        if b.etype in ("authentication policylabel", "authentication vserver", "vpn vserver") and b.opt("nextfactor"):
            nxt[b.owner if b.etype == "authentication policylabel" else ""].add(b.opt("nextfactor"))
    seen_cycles = set()

    def walk(n, path):
        for m in sorted(nxt.get(n, ())):
            if m in path:
                cyc = tuple(sorted(path[path.index(m):]))
                if cyc not in seen_cycles:
                    seen_cycles.add(cyc)
                    ent = ctx.cfg.get("authentication policylabel", m)
                    yield ctx.finding("LOG-009", ent, etype="authentication policylabel", name=m, chain=" -> ".join(path[path.index(m):] + [m]))
            elif m in nxt:
                yield from walk(m, path + [m])

    for start in sorted(k for k in nxt if k):
        yield from walk(start, [start])
