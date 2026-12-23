# Changelog
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versioning: [SemVer](https://semver.org/) (before 1.0 the
interface may change between minor versions).

## [Unreleased]

## [0.5.3] - 2026-12-23
### Security
- Hardening after three code-scanning findings (no exploitable path was found; the values involved come from the program itself): HTTP header values of the local interface are checked for line breaks and control characters; the download links of the restore result encode the id, language and token; the editor view only returns to the start page through an address of the expected form.

## [0.5.2] - 2026-12-23
### Added
- Restore: `nsviz restore` and section 6 of the local interface turn an anonymized config that came back with changes (or only a few commands) into the original names, addresses and secrets. Unchanged lines become the original lines again, changed and new lines are translated value by value. Output: whole config, commands for the changes only, and an editor view.
- Editor view for the restored config (own window): new, changed, missing and doubtful places in colour with the exact spot underlined, jump to the previous/next place (buttons, F8), whole config / changes only / to check, overview strip, search. In the local interface each place can be corrected, accepted or rejected there; the downloads follow the decisions. After the last place the view offers to save; closing with decisions that were not downloaded asks first.
- Misspelled replacement names (`servicegroup_0072xxx`) are marked, with the probably meant original as a suggestion, and cannot be accepted by accident.
- Whatever cannot be resolved (missing secrets, unknown pseudonyms, addresses outside the mapping, changed bindings) is written as a comment marked `CHECK` and is not active.
### Changed
- The mapping table (`--map-file`, GUI) now also contains subnets, IPv6 addresses, the anonymized text and fingerprints of the originals, which are needed for restoring. It contains no secrets. In the JSON, the former `files` is now `filenames`. Mapping tables of earlier versions cannot be used for restoring.

## [0.5.1] - 2026-12-23
### Security
- HA differences and their evidence showed passwords and keys unmasked in the report, JSON and CSV. All outputs now use the same masking; a differing secret is reported as "masked value differs". Reports created with earlier versions from HA pairs should be treated like the original configuration.
- Masking and anonymization now also cover `-passcrypt`, `-secondaryPassword`, `-salt`, `-psk`, `-applicationSecret`, `-sitePassword`, `-kcdPassword`, `-domainUserPasswd` and similar options, SNMP communities, `Authorization` headers, user information in URLs, and passwords in script arguments and comments. Limits: see `docs/PRIVACY.md`.
### Fixed
- Cleanup: with several files of the same name, references of one file could be read from the other, so an object could be marked as safe to delete although its name was still used.
- `TLS-002` now also reports TLS 1.0/1.1 when they are not configured, because the vendor default is enabled (severity medium; explicitly enabled stays high). Virtual servers with a profile that is not part of the file are left out.
- Files with the same name from different folders are kept apart (`a/ns.conf`, `b/ns.conf`), also for roles and HA pairs; an upload in the GUI no longer replaces a file that was added by path.
- Files with a byte order mark or in UTF-16 are read correctly.
- IPv6 addresses of servers are treated as addresses, not as host names, and are used for linking.
- Several routes to the same network address (different netmask or gateway) are no longer merged into one.
- Anonymization: the marker `removed` is no longer replaced by a pseudonym.

## [0.5.0] - 2026-12-10
### Added
- Config tab: the loaded `ns.conf` as text with syntax colours (command, object type, name, option, value, comment) in the left margin a status bar and symbol per finding (not by colour alone), dead/unused configuration dimmed, wavy underline at the affected text (rules can name it with `span`), finding navigation, search and a switcher between the loaded configs. Secrets are masked; an anonymized report shows the anonymized lines.
- macOS: menu bar item while the GUI runs ("nsviz x.y.z is running (port N)", *Open window*, *Quit nsviz*, texts in English and German). Closing the browser window no longer leaves an invisible server behind; the app has no Dock icon (`LSUIElement`).
- macOS: a second start (double-click, `nsviz gui`) does not start another server, it opens the window of the running one. The port and token for this are kept in `~/Library/Application Support/nsviz/instance.json` (mode 0600, removed on quit; a stale file is detected and ignored).
- `nsviz gui --no-tray`: old behaviour without menu bar item.
- Logic checks (`LOG-001`...`LOG-009`): client authentication without CA certificate, nFactor next-factor cycle, intranet IP range or intranet application bound globally and on the gateway vServer, policy bound globally and on a vServer, gateway with authentication OFF but an authentication policy bound, monitor bound although health monitoring is off, protocol/port mismatch, policy bound twice to one owner.
- NIST checks (`TLS-017`...`TLS-019`): cipher suites without forward secrecy, CBC suites (no AEAD), OCSP stapling; NIST SP 800-52 Rev. 2 and NIST IR 8547 added as references to the TLS rules.
- Vendor guidance checks: login encryption (`AAA-009`), split DNS (`VPN-004`), cipher redirect (`TLS-020`), cluster secure heartbeats (`CLU-003`), RPC node security (`NET-004`), HttpOnly cookie flag (`LB-004`).
- TLS checks: hybrid post-quantum key exchange (`TLS-013`, `TLS-014`), server certificate without linked CA certificate (`TLS-015`, hint only), unused SSL profile (`TLS-016`).
### Changed
- The macOS app is built with the PyObjC Cocoa bindings (MIT, build and app only). Running from source stays standard library only; without PyObjC the GUI behaves as before.
- Overview: with no findings the report shows how many rules were checked ("N rules checked, 0 findings"); if no rules are loaded at all it shows a warning instead of the "no findings" message.
### Fixed
- Packaged app (macOS/Windows): the rule modules were not part of the bundle, so the checks (misconfiguration, best practice, BSI/vendor guidance) returned no findings. The rule modules are now imported explicitly and collected by the build; a test guards the list.

## [0.4.3] - 2026-11-26
### Security
- GUI: "add by path" now reads only below the home folder, the start folder or folders given with `nsviz gui --allow-root DIR`; paths are resolved (no `..`, no symlink escape) before the check. Files elsewhere can still be added by upload.
- Report/GUI front end: all values interpolated into HTML templates are now escaped; Markdown export escapes backslashes as well as pipes; hostname check for DNS root hints matches whole labels; the GUI resolves user-supplied local paths and accepts only files or folders (code-scanning findings).

## [0.4.2] - 2026-11-24
### Changed
- License: Apache License 2.0 (before: all rights reserved); `NOTICE` added.

### Added
- `scripts/release.sh`: guided release from tag to published release (checks, tag, wait for the build, signing, publish, verify); tag and publish ask for a typed confirmation; `--dry-run`.
- `scripts/publish_release.sh`: one command for the macOS release step (download from the draft, sign, notarize, staple, upload, merge checksums; never publishes), with log file and retries; `release_macos.sh` retries notarization on network errors.

## [0.4.1] - 2026-11-22
### Added
- macOS app bundle `nsviz.app` (PyInstaller, `scripts/build_app.py --bundle`) for Apple silicon and Intel: double-click
  opens the GUI. The command line is part of the bundle (`nsviz.app/Contents/MacOS/nsviz`).
- macOS releases as signed and notarized DMG (app, *Applications* link, app icon as volume icon); the app icon is created
  from `assets/nsviz-icon.svg` in the release workflow.
- `scripts/release_macos.sh` (one run per architecture: sign the bundle, build the DMG, notarize, staple) and
  `scripts/sign_app_macos.sh`; `docs/SIGNING.md` describes the flow.
### Changed
- macOS is delivered only as an app in a DMG; there is no separate command-line download and no installer package.
- The packaged app writes console output only when a console exists (start by double-click).
- README: macOS download names and start instructions.
### Removed
- `scripts/sign_macos.sh` (replaced by `scripts/sign_app_macos.sh`).

## [0.4.0] - 2026-11-21
### Added
- 22 further rules (82 in total): load balancing (health monitor, backup vServer loop), content switching, TLS options on
  vServers, network (routes, VLANs, traffic domains), cluster, application firewall, rewrite and responder bind points,
  Gateway (default authorization, STA, login attempts), management services and configuration quality.
- Rule configuration (`--rules`, GUI option): disable rules, change severities, record accepted exceptions with a reason
  and an optional expiry date. Accepted exceptions are listed in the Findings tab.
- `nsviz compare`: compares two configuration states per device (added, removed and changed objects and lines, new and
  resolved findings) and writes an HTML report.
- draw.io export of the topology.
- `docs/SIGNING.md`: signing and notarization of the macOS releases, notes on the unsigned Windows build;
  `scripts/sign_macos.sh` and an entitlements file.
### Changed
- Documentation, interface texts and release notes revised for end users, IT departments and service providers.
- Architecture document rewritten as a description of the current design.
- Faster analysis of large configurations through an index for bindings and certificate links (24,000 objects: 27 s to 10 s).

## [0.3.10] - 2026-11-21
### Added
- Release builds for Windows and macOS (Apple silicon and Intel) with GitHub Actions; a version tag creates a draft
  release with the files and SHA-256 checksums.
- README with key features, screenshots of the demo environment and getting started; issue and pull request templates;
  Dependabot for the GitHub Actions.
- Demo environment: Gateway with two session policies (ICA proxy, StoreFront).
### Fixed
- Packaged app: `--version` and the start failed because the code fingerprint read source files that are not packaged.
- Gateway tab: StoreFront URLs wrap at "/" instead of letter by letter.
- Rule catalog (`docs/RULES*.md`) lacked the cleanup rules.

## [0.3.9] - 2026-11-21
### Security
- Test data uses documentation addresses (RFC 5737) instead of public addresses where the test allows it.
- `.gitignore` excludes report exports, cleanup and rollback batches, transfer bundles and archives.

## [0.3.x] - 2026-11-21
### Added
- Gateway tab: parameters of each session policy with the global VPN settings and the effective value; client certificate
  authentication; endpoint analysis (pre-authentication policies, nFactor EPA factors, client security); export of the page
  as PNG, SVG or PDF.
- nFactor tab: client certificate on entry and authentication vServer; parameters of each authentication action; export of
  the page as PNG, SVG or PDF.
- Cleanup analysis with an ordered batch (`unbind`, `rm`) and a rollback batch.
- Configuration export of selected objects, optionally with all objects they depend on.
### Fixed
- Cleanup detection: an object counts as certain only when no remaining line names it; removal order follows the
  dependencies in the configuration lines; the rollback restores objects in reverse order and comments out lines with masked
  secrets.
- Configuration export uses the selected object by default; the Gateway export contains only the Gateway and what it needs.
- HTML-encoded configuration files (`&quot;` instead of `"`) are decoded.

## [0.2.x] - 2026-11-21
### Added
- Local interface `nsviz gui` (127.0.0.1 only, token, standard library only) to select configurations, roles, HA pairs, link
  map and options and to create the report.
- Linking of devices: suggestions by address, port and name, confirmation, manual links, hosts file import, link map,
  optional DNS lookup (`nsviz resolve`).
- Anonymization (`nsviz anonymize`, GUI section 5): consistent pseudonyms by category, secrets always removed, optional
  removal of comments, time zone and location data, structure check before and after.
- Export dialog: PNG, SVG, PDF, CSV, JSON and Markdown, scope all, view or selection, original or anonymized names.
- Debug mode (`--debug`) with anonymized description of the rule and configuration line behind every connection.
- Dependency analysis: objects not reachable from an addressable vServer or a global binding are marked; rules DEP-001 and
  DEP-002; FQDN targets are marked and resolved through the DNS records of the appliance.
- Report: Content Security Policy (no external requests), version and code fingerprint in the header.
### Changed
- Topology redesigned: cards with icons, tier columns per device or HA pair, several layouts, path highlighting, minimap,
  collapsible legend, high-contrast and dark variants.
- More complete dependency detection (policy invocation, Unified Gateway behind content switching, certificate chains, global
  STA servers, session action types, bookmarks), checked against a broad set of NetScaler configurations.

## [0.1.x] - 2026-11-21
### Added
- Parser for `ns.conf` (13.1, 14.1, 15.1), entity model, topology graph, HA pair detection and comparison, double-hop chains.
- About 60 rules (misconfiguration, best practice, compliance) with confidence levels, rationale, remediation and sources.
- Single-file offline HTML report: topology, findings, inventory, project view, rule catalog, overview with health score.
- Interface in 8 languages, light and dark mode, keyboard control, reduced-motion support; rule texts in English and German.
- CSV and JSON export, `--fail-on` exit code for CI, masking of secrets in embedded configuration lines.
