"""Logic checks (LOG-nnn): configurations that load and run but contradict themselves or are redundant.

Typical cases: the same thing bound globally and on a vServer, a setting that another setting switches off, a binding
that can never take effect. Where the vendor behaviour is an assumption, the rule is marked ``heuristic``/``likely``.
"""
from __future__ import annotations

import ipaddress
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
                                          gnet=str(gn), vnet=str(n))
                        break
            app = b.opt("intranetapplication")
            if app and app in g_app:
                yield ctx.finding("LOG-001.app", vs, line=b.line, evidence=[g_app[app].raw, b.raw], app=app)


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
                                          policy=n, gtype=gtype)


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
            yield ctx.finding("LOG-003", e, evidence=ctx.evidence(e)[:1] + ev[:4])


@rule("LOG-005", "medium", "misconfig")
def monitor_bound_but_off(ctx):
    """Monitor bound to a service/service group that has -healthMonitor NO (the monitor is never used)."""
    for t in ("service", "servicegroup"):
        for e in ctx.ents(t):
            if (e.opt("healthmonitor") or "").upper() != "NO":
                continue
            mons = [b for b in ctx.cfg.binds(t, e.name) if b.opt("monitorname")]
            if mons:
                yield ctx.finding("LOG-005", e, evidence=ctx.evidence(e)[:1] + [m.raw for m in mons[:3]])


@rule("LOG-006", "low", "misconfig", [], confidence="heuristic")
def proto_port_mismatch(ctx):
    """Protocol and well-known port do not fit (SSL on 80, HTTP on 443)."""
    for t in VSERVER_TYPES:
        for e in ctx.ents(t):
            if len(e.args) < 4:
                continue
            proto, port = e.args[1].upper(), e.args[3]
            if (proto == "SSL" and port == "80") or (proto == "HTTP" and port == "443"):
                yield ctx.finding("LOG-006", e, proto=proto, port=port)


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
                              evidence=[x.raw for x in lst[:3]], policy=n)
