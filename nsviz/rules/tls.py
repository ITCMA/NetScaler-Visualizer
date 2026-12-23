"""TLS/Zertifikate."""
import re

from . import rule

TR = "BSI TR-02102-2 (Verwendung von Transport Layer Security)"
CON1 = "BSI IT-Grundschutz CON.1 Kryptokonzept"
SDG = "Citrix/NetScaler Secure Deployment Guide (TLS)"
NIST52 = "NIST SP 800-52 Rev. 2 (Guidelines for the Selection, Configuration, and Use of TLS)"
NIST8547 = "NIST IR 8547 (Transition to Post-Quantum Cryptography Standards)"
WEAK = re.compile(r"(RC4|3DES|DES-CBC|(^|-)DES(-|$)|EXP|NULL|MD5|ADH|AECDH|ANON)", re.I)
WEAK_GROUPS = {"ALL", "DEFAULT_BACKEND_ALL"}


@rule("TLS-001", "critical", "compliance", [NIST52, TR, CON1])
def ssl3(ctx):
    for vs in ctx.ssl_frontends():
        if ctx.effective_ssl(vs).get("ssl3") == "ENABLED":
            yield ctx.finding("TLS-001", vs)


@rule("TLS-002", "high", "compliance", [NIST52, TR])
def tls10(ctx):
    for vs in ctx.ssl_frontends():
        s = ctx.effective_ssl(vs)
        old = [v for v, k in (("TLS 1.0", "tls1"), ("TLS 1.1", "tls11")) if s.get(k) == "ENABLED"]
        if old:
            yield ctx.finding("TLS-002", vs, versions=" + ".join(old))
        elif vs.args[1].upper() != "DTLS" and not s.get("_unknown"):
            # not set anywhere: the vendor default applies, which is ENABLED for both versions
            default = [v for v, k in (("TLS 1.0", "tls1"), ("TLS 1.1", "tls11")) if k not in s]
            if default:
                yield ctx.finding("TLS-002.default", vs, severity="medium", versions=" + ".join(default))


@rule("TLS-003", "high", "compliance", [NIST52, TR, SDG])
def weak_ciphers(ctx):
    targets = [(vs, "ssl vserver", vs.name) for vs in ctx.ssl_frontends()]
    targets += [(p, "ssl profile", p.name) for p in ctx.ents("ssl profile")]
    seen = set()
    for ent, et, name in targets:
        names = ctx.cipher_names(name, et)
        bad = sorted({n for n in names if WEAK.search(n) or n.upper() in WEAK_GROUPS})
        if bad and (et, name) not in seen:
            seen.add((et, name))
            yield ctx.finding("TLS-003", ent, etype=et, name=name, bad=", ".join(bad))


@rule("TLS-004", "high", "misconfig", [NIST52, TR])
def tls12_off(ctx):
    for vs in ctx.ssl_frontends():
        if ctx.effective_ssl(vs).get("tls12") == "DISABLED":
            yield ctx.finding("TLS-004", vs)


@rule("TLS-005", "low", "best-practice", [NIST52, TR], confidence="likely")
def tls13_off(ctx):
    for vs in ctx.ssl_frontends():
        if ctx.effective_ssl(vs).get("tls13") == "DISABLED":
            yield ctx.finding("TLS-005", vs)


@rule("TLS-006", "medium", "best-practice", [NIST52, SDG])
def reneg(ctx):
    for vs in ctx.ssl_frontends():
        if ctx.effective_ssl(vs).get("denysslreneg") == "NO":
            yield ctx.finding("TLS-006", vs)


@rule("TLS-007", "high", "best-practice", [SDG, CON1])
def default_cert(ctx):
    for b in ctx.cfg.binds("ssl vserver"):
        if (b.opt("certkeyname") or "") == "ns-server-certificate":
            vs = next((e for t in ("lb vserver", "cs vserver", "vpn vserver", "authentication vserver") if (e := ctx.cfg.get(t, b.owner))), None)
            if vs:
                yield ctx.finding("TLS-007", vs, line=b.line, evidence=[b.raw])


@rule("TLS-008", "high", "misconfig", [])
def no_cert(ctx):
    for vs in ctx.ssl_frontends():
        if vs.args[1].upper() == "DTLS":
            continue
        if not any(b.opt("certkeyname") for b in ctx.cfg.binds("ssl vserver", vs.name)):
            yield ctx.finding("TLS-008", vs)


@rule("TLS-009", "low", "best-practice", [SDG])
def expiry(ctx):
    for e in ctx.ents("ssl certkey"):
        if (e.opt("expirymonitor") or "").upper() == "DISABLED":
            yield ctx.finding("TLS-009", e)


@rule("TLS-010", "medium", "compliance", [TR, NIST52, "BSI IT-Grundschutz NET.1.1 Netzarchitektur und -design (Absicherung interner Verbindungen)"], confidence="heuristic")
def backend_tls(ctx):
    for et in ("service", "servicegroup"):
        for e in ctx.ents(et):
            if len(e.args) > (2 if et == "service" else 1) and e.args[2 if et == "service" else 1].upper() in ("SSL", "SSL_TCP"):
                sv = ctx.cfg.get("ssl " + et, e.name)
                auth = (sv.opt("serverauth") if sv else None) or ""
                prof = ctx.cfg.get("ssl profile", sv.opt("sslprofile")) if sv and sv.opt("sslprofile") else None
                if prof and (prof.opt("serverauth") or "").upper() == "ENABLED":
                    continue
                if auth.upper() != "ENABLED":
                    yield ctx.finding("TLS-010", e)


@rule("TLS-011", "low", "best-practice", ["BSI IT-Grundschutz APP.3.2 Webserver / APP.3.1 Webanwendungen und Webservices"], confidence="heuristic")
def hsts(ctx):
    if not ctx.ssl_frontends():
        return
    has = any("strict-transport-security" in " ".join(" ".join(v) for v in a.opts.values()).lower() + " ".join(a.args).lower()
              for a in ctx.ents("rewrite action"))
    has = has or any((p.opt("hsts") or "").upper() == "ENABLED" for p in ctx.ents("ssl profile"))
    has = has or any((sv.opt("hsts") or "").upper() == "ENABLED" for sv in ctx.ents("ssl vserver"))
    if not has:
        yield ctx.finding("TLS-011", etype="rewrite action", name="")


# --- post-quantum, profile and chain checks -----------------------------------------------------------------------
PQC_DOC = "NetScaler documentation: Support for Hybrid Post-Quantum Cryptography on the front end (docs.netscaler.com, SSL)"
PQC_CURVES = {"X25519_MLKEM768", "ALL"}


def _bound_curves(ctx, etype: str, name: str) -> set[str]:
    return {(b.opt("ecccurvename") or "").upper() for b in ctx.cfg.binds(etype, name) if b.opt("ecccurvename")}


@rule("TLS-013", "low", "best-practice", [PQC_DOC, NIST8547, "BSI TR-02102-2 (Verwendung von Transport Layer Security)"], confidence="likely")
def pqc_missing(ctx):
    """Hybrid PQC key exchange (X25519_MLKEM768) is only available through an enhanced SSL profile on the front end."""
    done = set()
    for vs in ctx.ssl_frontends():
        if vs.args[1].upper() == "DTLS":
            continue
        s = ctx.effective_ssl(vs)
        prof = s.get("_profile", "")
        if prof:
            if prof in done:
                continue
            done.add(prof)
            ent = ctx.cfg.get("ssl profile", prof)
            if _bound_curves(ctx, "ssl profile", prof) & PQC_CURVES:
                continue
            yield ctx.finding("TLS-013", ent, etype="ssl profile", name=prof, vserver=vs.name)
        else:
            yield ctx.finding("TLS-013.noprofile", vs)


@rule("TLS-014", "low", "misconfig", [PQC_DOC], confidence="heuristic")
def pqc_without_tls13(ctx):
    """PQC curve bound while TLS 1.3 is disabled (assumption: hybrid key exchange of browsers is negotiated with TLS 1.3)."""
    for p in ctx.ents("ssl profile"):
        if (_bound_curves(ctx, "ssl profile", p.name) & PQC_CURVES) and (p.opt("tls13") or "").upper() == "DISABLED":
            yield ctx.finding("TLS-014", p, etype="ssl profile", name=p.name)


@rule("TLS-015", "info", "best-practice", [], confidence="heuristic")
def chain_not_linked(ctx):
    """Server certificate without a linked CA certificate in the configuration (chain possibly incomplete).
    Only a hint: a ns.conf has no issuer data; a chain delivered in the certificate file or bound as CA is not visible."""
    linked = {c for c, _ in ctx.cfg.links}
    done = set()
    for vs in ctx.ssl_frontends():
        if vs.args[1].upper() == "DTLS":
            continue
        binds = ctx.cfg.binds("ssl vserver", vs.name)
        if any((b.opt("ca") or "").upper() in ("", "TRUE") and "ca" in b.opts for b in binds):
            continue  # a CA certificate is bound on the vServer (chain or client authentication)
        for b in binds:
            c = b.opt("certkeyname")
            if c and "ca" not in b.opts and c not in linked and c != "ns-server-certificate" and c not in done:
                done.add(c)
                ent = ctx.cfg.get("ssl certkey", c)
                if ent is not None and ent.opt("ca") is None and not any(x == c for _, x in ctx.cfg.links):
                    yield ctx.finding("TLS-015", ent, vserver=vs.name, line=ent.line)


@rule("TLS-016", "low", "best-practice", [SDG], confidence="likely")
def profile_unused(ctx):
    """SSL profile that no vServer, service or other profile uses."""
    used = set()
    for t in ("ssl vserver", "ssl service", "ssl servicegroup", "ssl profile"):
        used |= {e.opt("sslprofile") for e in ctx.ents_all(t) if e.opt("sslprofile")}  # 'set ssl vserver' alone creates an implicit entity
    for t in ("lb vserver", "cs vserver", "vpn vserver", "authentication vserver", "service", "servicegroup"):
        used |= {e.opt("sslprofile") for e in ctx.ents(t) if e.opt("sslprofile")}
    sp = ctx.cfg.single("ssl parameter")
    for p in ctx.ents("ssl profile"):
        if p.name.startswith("ns_default_") or p.name in used:
            continue
        if sp and (sp.opt("defaultprofile") or "").upper() == "ENABLED" and p.name.startswith("ns_"):
            continue
        yield ctx.finding("TLS-016", p)


# Cipher names of the appliance: "TLS1.2-ECDHE-RSA-AES128-GCM-SHA256", "TLS1.3-AES256-GCM-SHA384", "TLS1-AES-128-CBC-SHA".
_CIPHER = re.compile(r"^(SSL3|TLS1(\.[0-3])?)-", re.I)


def _bound_cipher_names(ctx):
    seen = set()
    targets = [(vs, "ssl vserver", vs.name) for vs in ctx.ssl_frontends()] + [(p, "ssl profile", p.name) for p in ctx.ents("ssl profile")]
    for ent, et, name in targets:
        for n in ctx.cipher_names(name, et):
            if _CIPHER.match(n) and (et, name, n) not in seen:
                seen.add((et, name, n))
                yield ent, et, name, n


@rule("TLS-017", "medium", "compliance", [NIST52, NIST8547, TR], confidence="likely")
def rsa_key_exchange(ctx):
    """Cipher suites without ephemeral key exchange (RSA key transport): no forward secrecy; NIST allows it only for a transition."""
    bad = {}
    for ent, et, name, n in _bound_cipher_names(ctx):
        u = n.upper()
        if not (re.search(r"ECDHE|DHE|EDH", u) or u.startswith("TLS1.3-")):
            bad.setdefault((et, name), (ent, []))[1].append(n)
    for (et, name), (ent, names) in bad.items():
        yield ctx.finding("TLS-017", ent, etype=et, name=name, bad=", ".join(sorted(names)[:6]) + (" …" if len(names) > 6 else ""))


@rule("TLS-018", "low", "best-practice", [NIST52, TR], confidence="heuristic")
def non_aead(ctx):
    """CBC cipher suites (no AEAD) are bound; NIST prefers AEAD (GCM/CCM) and plans to require it."""
    bad = {}
    for ent, et, name, n in _bound_cipher_names(ctx):
        u = n.upper()
        if re.search(r"ECDHE|DHE|EDH", u) and not re.search(r"GCM|CCM|CHACHA", u):
            bad.setdefault((et, name), (ent, []))[1].append(n)
    for (et, name), (ent, names) in bad.items():
        yield ctx.finding("TLS-018", ent, etype=et, name=name, bad=", ".join(sorted(names)[:6]) + (" …" if len(names) > 6 else ""))


@rule("TLS-019", "low", "best-practice", [NIST52], confidence="likely")
def ocsp_stapling(ctx):
    """NIST SP 800-52 expects support for certificate status requests (OCSP stapling) on the server."""
    for vs in ctx.ssl_frontends():
        if vs.args[1].upper() == "DTLS":
            continue
        if ctx.effective_ssl(vs).get("ocspstapling") != "ENABLED":
            yield ctx.finding("TLS-019", vs)
