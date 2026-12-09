"""Checks from the vendor's secure deployment guidance (docs.netscaler.com, "Best practices for NetScaler MPX, VPX and SDX security").

Every rule here names a setting that the guide recommends explicitly. Defaults are taken as stated there; where a
default is not known from the guide the rule only fires on an explicit contrary value.
"""
from __future__ import annotations

from . import rule

SDG_GW = "NetScaler Secure Deployment Guide: Gateway security recommendations"
SDG_NET = "NetScaler Secure Deployment Guide: Network security"
SDG_APP = "NetScaler Secure Deployment Guide: Securing pass-through traffic"
SDG_ADM = "NetScaler Secure Deployment Guide: Administration and management"


def _val(ent, key, default=""):
    return ((ent.opt(key) if ent else None) or default).upper()


@rule("AAA-009", "low", "best-practice", [SDG_GW], confidence="likely")
def login_encryption(ctx):
    """Gateway/AAA with nFactor: encryption of the login fields (`set aaa parameter -loginEncryption ENABLED`)."""
    if not (ctx.ents("vpn vserver") or ctx.ents("authentication vserver")):
        return
    ap = ctx.cfg.single("aaa parameter")
    if _val(ap, "loginencryption") != "ENABLED":
        yield ctx.finding("AAA-009", etype="aaa parameter", name="")


@rule("VPN-004", "info", "best-practice", [SDG_GW], confidence="likely")
def split_dns(ctx):
    """Split DNS: the guide recommends REMOTE (the CLI default is BOTH); a session action overrides the global value."""
    if not ctx.ents("vpn vserver"):
        return
    vp = ctx.cfg.single("vpn parameter")
    if _val(vp, "splitdns", "BOTH") != "REMOTE":
        yield ctx.finding("VPN-004", etype="vpn parameter", name="", val=_val(vp, "splitdns", "BOTH"))
    for sa in ctx.ents("vpn sessionaction"):
        v = _val(sa, "splitdns")
        if v and v != "REMOTE":
            yield ctx.finding("VPN-004", sa, val=v)


@rule("TLS-020", "low", "best-practice", [SDG_ADM], confidence="likely")
def cipher_redirect(ctx):
    """Cipher redirection enabled on an SSL vServer or SSL profile (the guide recommends DISABLED)."""
    for t in ("ssl vserver", "ssl profile"):
        for e in ctx.ents_all(t):
            if _val(e, "cipherredirect") == "ENABLED":
                yield ctx.finding("TLS-020", e, etype=t, name=e.name)


@rule("CLU-003", "low", "best-practice", [SDG_NET], confidence="likely")
def cluster_secure_heartbeats(ctx):
    for e in ctx.ents("cluster instance"):
        if _val(e, "secureheartbeats") != "ENABLED":
            yield ctx.finding("CLU-003", e)


@rule("NET-004", "info", "best-practice", [SDG_NET], confidence="likely")
def rpcnode_insecure(ctx):
    """RPC node (HA/GSLB/cluster communication) without -secure: the guide recommends `-secure YES` (and certificate validation)."""
    for e in ctx.ents_all("ns rpcnode"):
        if _val(e, "secure") not in ("YES", "ON"):
            yield ctx.finding("NET-004", e, etype="ns rpcnode", name=e.name)


@rule("LB-004", "medium", "best-practice", [SDG_APP], confidence="likely")
def httponly_cookie(ctx):
    """Persistence cookie without the HttpOnly flag (`set lb parameter -HttpOnlyCookieFlag`; enabled by default)."""
    lp = ctx.cfg.single("lb parameter")
    if _val(lp, "httponlycookieflag") == "DISABLED":
        yield ctx.finding("LB-004", etype="lb parameter", name="")
