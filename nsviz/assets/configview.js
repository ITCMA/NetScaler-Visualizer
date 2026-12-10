// ---- Config tab: the ns.conf as text, syntax in font colour, status as bar + symbol -----------------------------------
// Data: D.configs[i] = { file, device, group, role, version, lines[], anon[] } (secrets masked like the object lines).
// Status per line comes from D.findings (file + line) and from the cleanup analysis (CL, see cleanup.js).
// Large files: only the visible rows are in the DOM (fixed row height, virtual scrolling).
const CV = D.configs || [];
const CV_RH = 26, CV_ST = ['err', 'warn', 'note', 'dead'], CV_GLYPH = { err: '✕', warn: '!', note: 'i', dead: '–' };
const cvSt = { sel: 0, flt: 'all', mark: true, dim: true, nocmt: false, anon: false, sev: new Set(CV_ST), cur: -1, line: 0, q: '', hits: [], hitIdx: -1, view: {} };
const cvFam = new Set(D.meta.parse.families), cvOne = new Set(D.meta.parse.one_word);
const cvStatusOf = s => ({ critical: 'err', high: 'err', medium: 'warn' }[s] || 'note');
const cvRank = s => CV_ST.indexOf(s);
const cvMarkCache = {};
// line -> nodes that carry it (a line can belong to several nodes, e.g. a bind line)
const cvOwners = {}; D.nodes.forEach(n => (n.lines || []).forEach(l => { (cvOwners[l.file + '\u0000' + l.line] = cvOwners[l.file + '\u0000' + l.line] || []).push(n.id); }));
function cvMarks(ci) {
  if (cvMarkCache[ci]) return cvMarkCache[ci];
  const cfg = CV[ci], rows = new Map(), get = ln => { let r = rows.get(ln); if (!r) { r = { st: '', fs: [], dead: '' }; rows.set(ln, r); } return r; };
  D.findings.forEach(f => {
    if (f.file !== cfg.file) return;
    let ln = f.line; if (!ln && f.node && nodeById[f.node]) { const l = (nodeById[f.node].lines || []).find(x => x.file === cfg.file); ln = l && l.line; }
    if (!ln || ln > cfg.lines.length) return;
    const r = get(ln), s = cvStatusOf(f.severity); r.fs.push(f);
    if (!r.st || cvRank(s) < cvRank(r.st)) r.st = s;
  });
  // dead configuration: every node that owns the line is a cleanup candidate
  Object.keys(cvOwners).forEach(k => {
    const [file, line] = k.split('\u0000'); if (file !== cfg.file) return;
    const own = cvOwners[k].filter(id => nodeById[id] && nodeById[id].kind !== 'device'); if (!own.length || !own.every(id => CL[id])) return;
    const ln = +line; if (!ln || ln > cfg.lines.length) return;
    const r = get(ln); r.dead = own.some(id => CL[id].cat === 'unused') ? 'u' : 'd'; if (!r.st) r.st = 'dead';
  });
  const list = [...rows.keys()].sort((a, b) => a - b), cnt = { err: 0, warn: 0, note: 0, dead: 0 };
  rows.forEach(r => { if (r.st && r.st !== 'dead') cnt[r.st]++; if (r.dead) cnt.dead++; });
  return cvMarkCache[ci] = { rows, list, cnt };
}
const cvText = (ci, i) => cvSt.anon ? (CV[ci].anon[i] || '') : CV[ci].lines[i];
// ---- tokens ----
function cvTok(line) {
  const out = []; const re = /"(?:[^"\\]|\\.)*"?|\s+|\S+/g; let m;
  while ((m = re.exec(line))) out.push({ s: m[0], at: m.index, ws: /^\s/.test(m[0]) });
  return out;
}
function cvClass(line, toks) {
  const cls = toks.map(() => ''); const w = toks.map((x, i) => i).filter(i => !toks[i].ws);
  if (!w.length) return cls;
  if (toks[w[0]].s[0] === '#') { toks.forEach((_, i) => cls[i] = 'cv-cm'); return cls; }
  cls[w[0]] = 'cv-c';
  let n = 0; const first = (toks[w[1]] || { s: '' }).s.toLowerCase();
  if (cvOne.has(first)) n = 1; else if (cvFam.has(first) && w[2] !== undefined && !/^-[A-Za-z]/.test(toks[w[2]].s)) n = 2; else if (w[1] !== undefined) n = 1;
  for (let k = 1; k <= n && w[k] !== undefined; k++) cls[w[k]] = 'cv-t';
  let named = false;
  for (let k = n + 1; k < w.length; k++) {
    const s = toks[w[k]].s;
    cls[w[k]] = /^-[A-Za-z]/.test(s) ? 'cv-p' : s[0] === '"' ? 'cv-s' : /^(\d+(\.\d+){0,3}([/:]\d+)?|ENABLED|DISABLED|ON|OFF|YES|NO|NONE)$/i.test(s) ? 'cv-v' : !named ? (named = true, 'cv-n') : '';
  }
  return cls;
}
// wavy underline: the finding's own span if a rule delivers one (f.span), else the object name
function cvWaves(text, r) {
  const rng = [];
  r.fs.forEach(f => {
    const st = cvStatusOf(f.severity), span = f.span || ''; let i = -1;
    if (span && (i = text.indexOf(span)) >= 0) { rng.push([i, i + span.length, st]); return; }
    const nm = (f.name || '').replace(/^"|"$/g, ''); if (!nm) return;
    const re = new RegExp('(^|[\\s"])(' + nm.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')(?=$|[\\s"])', 'g'); const m = re.exec(text);
    if (m && m.index > 0) rng.push([m.index + m[1].length, m.index + m[1].length + nm.length, st]);
  });
  return rng;
}
function cvCode(text, r) {
  if (!text) return '';
  const toks = cvTok(text), cls = cvClass(text, toks), rng = r && cvSt.mark ? cvWaves(text, r) : [];
  return toks.map((x, i) => {
    const w = rng.find(g => x.at < g[1] && x.at + x.s.length > g[0]);
    return `<span class="${(cls[i] + (w ? ' cv-w cv-w-' + w[2] : '')).trim()}">${esc(x.s)}</span>`;
  }).join('');
}
// ---- rows ----
function cvVisible(ci) {
  const M = cvMarks(ci), n = CV[ci].lines.length, out = [], on = ln => { const r = M.rows.get(ln); return r && r.st && cvSt.sev.has(r.st); };
  for (let ln = 1; ln <= n; ln++) {
    const txt = CV[ci].lines[ln - 1];
    if (cvSt.nocmt && /^\s*#/.test(txt) && !/^#NS\d/.test(txt)) continue;
    if (cvSt.flt === 'find' && !(on(ln) && M.rows.get(ln).fs.length)) continue;
    if (cvSt.flt === 'dead' && !(M.rows.get(ln) || {}).dead) continue;
    out.push(ln);
  }
  return out;
}
function cvRowHtml(ci, ln, M) {
  const r = M.rows.get(ln), st = r && r.st && cvSt.sev.has(r.st) && cvSt.mark ? r.st : '', txt = cvText(ci, ln - 1);
  const dead = cvSt.mark && cvSt.dim && r && r.dead && cvSt.sev.has('dead');
  const ids = st && r ? [...new Set(r.fs.map(f => f.rule))] : [];
  const chips = st && r ? '<span class="cv-chips">' + ids.slice(0, 2).map(id => {
    const f = r.fs.find(x => x.rule === id), s = cvStatusOf(f.severity); return `<span class="cv-chip cv-${s}">${CV_GLYPH[s]} ${esc(id)}</span>`;
  }).join('') + (ids.length > 2 ? `<span class="cv-chip cv-more" title="${esc(ids.join(', '))}">+${ids.length - 2}</span>` : '') + (r.dead ? `<span class="cv-chip cv-dead">${CV_GLYPH.dead} ${esc(t(r.dead === 'u' ? 'cv_chip_u' : 'cv_chip_d'))}</span>` : '') : '';
  const label = st ? ` aria-label="${esc(t('cv_st_' + st))}"` : '';
  return `<div class="cv-ln${st ? ' cv-s-' + st : ''}${dead ? ' cv-dim' : ''}${ln === cvSt.line ? ' cv-sel' : ''}${cvSt.hits.includes(ln) ? ' cv-hit' : ''}" data-ln="${ln}" style="height:${CV_RH}px"${label}>` +
    `<i class="cv-bar"></i><b class="cv-no">${ln}</b><b class="cv-gl" aria-hidden="true">${st ? CV_GLYPH[st] : ''}</b><code>${cvCode(txt, st ? r : null)}</code>${chips}</div>`;
}
function cvPaint() {
  const box = $('#cv-code'); if (!box || !CV.length) return;
  const ci = cvSt.sel, M = cvMarks(ci), rows = cvSt.view.rows || [], sc = $('#cv-scroll');
  const top = sc.scrollTop, h = sc.clientHeight || 600, a = Math.max(0, Math.floor(top / CV_RH) - 12), b = Math.min(rows.length, Math.ceil((top + h) / CV_RH) + 12);
  box.style.height = rows.length * CV_RH + 'px';
  $('#cv-rows').style.transform = `translateY(${a * CV_RH}px)`;
  $('#cv-rows').innerHTML = rows.slice(a, b).map(ln => cvRowHtml(ci, ln, M)).join('');
  const first = rows[Math.min(rows.length - 1, Math.floor(top / CV_RH))], last = rows[Math.min(rows.length - 1, Math.floor((top + h) / CV_RH))];
  $('#cv-range').textContent = rows.length ? t('cv_range', { a: first, b: last, n: CV[ci].lines.length }) : '';
  cvMiniView();
}
function cvRebuild(keepScroll) {
  const ci = cvSt.sel; cvSt.view.rows = cvVisible(ci);
  if (!keepScroll) $('#cv-scroll').scrollTop = 0;
  cvSearchRun(false); cvPaint(); cvMini(); cvNavInfo();
}
// ---- minimap (positions of marked lines in the visible list) ----
function cvMini() {
  const mm = $('#cv-mini'); if (!mm) return;
  const rows = cvSt.view.rows || [], M = cvMarks(cvSt.sel), n = rows.length || 1, b = {};
  rows.forEach((ln, i) => { const r = M.rows.get(ln); if (!r || !r.st || !cvSt.sev.has(r.st) || !cvSt.mark) return; const k = Math.round(i / n * 500); if (!b[k] || cvRank(r.st) < cvRank(b[k])) b[k] = r.st; });
  mm.innerHTML = Object.keys(b).map(k => `<i class="cv-m-${b[k]}" style="top:${k / 5}%"></i>`).join('') + '<u id="cv-mv"></u>';
  cvMiniView();
}
function cvMiniView() {
  const v = $('#cv-mv'), sc = $('#cv-scroll'); if (!v || !sc) return;
  const tot = Math.max(1, (cvSt.view.rows || []).length * CV_RH); v.style.top = (sc.scrollTop / tot * 100) + '%'; v.style.height = Math.max(1.5, sc.clientHeight / tot * 100) + '%';
}
// ---- navigation ----
function cvFindLines() { const M = cvMarks(cvSt.sel); return (cvSt.view.rows || []).filter(ln => { const r = M.rows.get(ln); return r && r.st && r.st !== 'dead' && cvSt.sev.has(r.st); }); }
function cvNavInfo() {
  const l = cvFindLines(), i = l.indexOf(cvSt.line); const el = $('#cv-pos'); if (el) el.textContent = l.length ? `${i >= 0 ? i + 1 : '–'} / ${l.length}` : '0';
}
function cvScrollTo(ln) {
  const i = (cvSt.view.rows || []).indexOf(ln); if (i < 0) return; const sc = $('#cv-scroll');
  const y = i * CV_RH; if (y < sc.scrollTop + CV_RH || y > sc.scrollTop + sc.clientHeight - 2 * CV_RH) sc.scrollTop = Math.max(0, y - sc.clientHeight / 3);
}
function cvSelect(ln, scroll) { cvSt.line = ln; if (scroll) cvScrollTo(ln); cvPaint(); cvDetail(); cvNavInfo(); }
function cvJump(dir) {
  const l = cvFindLines(); if (!l.length) return;
  let ln; if (dir > 0) ln = l.find(x => x > cvSt.line) || l[0]; else ln = [...l].reverse().find(x => x < cvSt.line) || l[l.length - 1];
  cvSelect(ln, true);
}
// ---- search ----
function cvSearchRun(jump) {
  const q = cvSt.q.trim().toLowerCase(), ci = cvSt.sel;
  cvSt.hits = q ? (cvSt.view.rows || []).filter(ln => cvText(ci, ln - 1).toLowerCase().includes(q)) : [];
  const el = $('#cv-hitn'); if (el) el.textContent = q ? (cvSt.hits.length ? t('cv_hits', { n: cvSt.hits.length }) : t('cv_nohit')) : '';
  if (jump && cvSt.hits.length) { cvSt.hitIdx = (cvSt.hitIdx + 1) % cvSt.hits.length; cvSelect(cvSt.hits[cvSt.hitIdx], true); }
  else { cvSt.hitIdx = -1; cvPaint(); }
}
// ---- detail panel ----
function cvDetail() {
  const box = $('#cv-detail'); if (!box) return;
  const ci = cvSt.sel, cfg = CV[ci], M = cvMarks(ci), ln = cvSt.line, r = ln && M.rows.get(ln);
  if (!ln) {
    box.innerHTML = `<h3>${esc(t('cv_sum'))}</h3>${cvCounts(M.cnt)}<p class="muted">${esc(t('cv_pick'))}</p>${CV.length > 1 ? `<p class="muted small">${esc(t('cv_ha_note'))}</p>` : ''}`; return;
  }
  const own = (cvOwners[cfg.file + '\u0000' + ln] || []).map(id => nodeById[id]).filter(n => n && n.kind !== 'device');
  const deadBox = r && r.dead ? `<div class="cl-det ${r.dead === 'u' ? 'cl-du' : 'cl-dd'}"><b>${esc(t(r.dead === 'u' ? 'cv_dead_u' : 'cv_dead_d'))}</b></div>` : '';
  box.innerHTML = `<h3>${esc(t('cv_line', { n: ln, f: cfg.file }))}</h3><pre class="cv-pre">${esc(cvText(ci, ln - 1))}</pre>` + deadBox +
    (r && r.fs.length ? r.fs.map(findingHtml).join('') : `<p class="muted">${esc(t('cv_nofind'))}</p>`) +
    (own.length ? `<h4>${esc(t('cv_obj'))}</h4><p>${own.slice(0, 4).map(n => `<a href="#" data-go="${esc(n.id)}">${esc(n.label)}</a> <span class="muted">${esc(kindLabel(n.kind))}</span>`).join('<br>')}</p>` : '');
  $$('#cv-detail [data-go]').forEach(a => a.onclick = e => { e.preventDefault(); goTo(a.dataset.go); });
}
const cvCounts = c => `<p class="cv-cnt">${CV_ST.map(s => `<span class="cv-chip cv-${s}">${CV_GLYPH[s]} ${esc(t('cv_st_' + s))} ${c[s]}</span>`).join(' ')}</p>`;
// ---- side panel ----
function cvSide() {
  const box = $('#cv-side'); if (!box) return;
  const list = CV.map((c, i) => { const M = cvMarks(i);
    return `<button class="nf-entry cv-cfg${i === cvSt.sel ? ' on' : ''}" data-i="${i}" aria-pressed="${i === cvSt.sel}"><b>${esc(c.file)}</b>
      <span class="cv-cnt">${CV_ST.filter(s => M.cnt[s]).map(s => `<span class="cv-chip cv-${s}" title="${esc(t('cv_st_' + s))}">${CV_GLYPH[s]} ${M.cnt[s]}</span>`).join('')}</span>
      <span class="muted nf-g">${esc([c.role && c.role !== 'unknown' ? c.role : '', c.version, t('cv_lines', { n: c.lines.length })].filter(Boolean).join(' · '))}</span></button>`; }).join('');
  const sw = (k, lab) => `<label class="chk"><span>${esc(t(lab))}</span><input type="checkbox" role="switch" data-k="${k}" ${cvSt[k] ? 'checked' : ''}></label>`;
  box.innerHTML = `<h2>${esc(t('cv_list', { n: CV.length }))}</h2>${list}
    <h4>${esc(t('cv_display'))}</h4>${sw('mark', 'cv_mark')}${sw('dim', 'cv_dim')}${sw('nocmt', 'cv_nocmt')}${sw('anon', 'cv_anon')}
    <h4>${esc(t('cv_status'))}</h4>${CV_ST.map(s => `<label class="chk cv-sevrow"><span><span class="cv-chip cv-${s}">${CV_GLYPH[s]}</span> ${esc(t('cv_st_' + s))}</span><input type="checkbox" data-s="${s}" ${cvSt.sev.has(s) ? 'checked' : ''}></label>`).join('')}
    <h4>${esc(t('cv_legend'))}</h4><p class="small muted">${esc(t('cv_lg_syn'))}</p><p class="small muted">${esc(t('cv_lg_bar'))}</p>`;
  $$('#cv-side .cv-cfg').forEach(b => b.onclick = () => { cvSt.sel = +b.dataset.i; cvSt.line = 0; cvSt.hitIdx = -1; cvSide(); cvToolbar(); cvRebuild(false); cvDetail(); });
  $$('#cv-side [data-k]').forEach(i => i.onchange = () => { cvSt[i.dataset.k] = i.checked; cvRebuild(true); cvDetail(); });
  $$('#cv-side [data-s]').forEach(i => i.onchange = () => { i.checked ? cvSt.sev.add(i.dataset.s) : cvSt.sev.delete(i.dataset.s); cvRebuild(true); });
}
function cvToolbar() {
  const M = cvMarks(cvSt.sel), nf = CV_ST.slice(0, 3).reduce((a, s) => a + M.cnt[s], 0);
  const seg = [['all', t('cv_all')], ['find', t('cv_onlyf', { n: nf })], ['dead', t('cv_onlyd', { n: M.cnt.dead })]];
  $('#cv-seg').innerHTML = seg.map(([k, l]) => `<button data-f="${k}" aria-pressed="${cvSt.flt === k}">${esc(l)}</button>`).join('');
  $$('#cv-seg button').forEach(b => b.onclick = () => { cvSt.flt = b.dataset.f; cvToolbar(); cvRebuild(false); });
  $('#cv-sel').innerHTML = CV.map((c, i) => `<option value="${i}" ${i === cvSt.sel ? 'selected' : ''}>${esc(c.file)}</option>`).join('');
}
function renderConfig() {
  const box = $('#config'); if (!box) return;
  if (!CV.length) { box.innerHTML = `<p class="muted">${esc(t('cv_empty'))}</p>`; return; }
  box.innerHTML = `<div class="cv-wrap"><aside id="cv-side" class="nf-list" aria-label="${esc(t('cv_list', { n: CV.length }))}"></aside>
    <div class="cv-main"><div class="cv-bar2"><div id="cv-seg" class="seg" role="group"></div>
      <span class="cv-jump"><button id="cv-pv" title="${esc(t('cv_prev'))}" aria-label="${esc(t('cv_prev'))}">◀</button><span id="cv-pos" aria-live="polite"></span><button id="cv-nx" title="${esc(t('cv_next'))}" aria-label="${esc(t('cv_next'))}">▶</button></span>
      <span id="cv-hitn" class="muted small"></span><input id="cv-q" type="search" placeholder="${esc(t('cv_search_ph'))}" aria-label="${esc(t('cv_search_ph'))}"></div>
    <div class="cv-bar3"><select id="cv-sel" aria-label="${esc(t('cv_list', { n: CV.length }))}"></select><span id="cv-range" class="muted"></span></div>
    <div class="cv-codewrap"><div id="cv-scroll" tabindex="0" role="region" aria-label="ns.conf"><div id="cv-code"><div id="cv-rows"></div></div></div><div id="cv-mini" role="img" aria-label="${esc(t('cv_minimap'))}"></div></div></div>
    <aside id="cv-detail" class="cv-detail" aria-live="polite"></aside></div>`;
  cvSide(); cvToolbar(); cvRebuild(false); cvDetail();
  const sc = $('#cv-scroll'); let raf = 0;
  sc.onscroll = () => { if (!raf) raf = requestAnimationFrame(() => { raf = 0; cvPaint(); }); };
  $('#cv-rows').onclick = e => { const r = e.target.closest('.cv-ln'); if (r) cvSelect(+r.dataset.ln, false); };
  $('#cv-sel').onchange = e => { cvSt.sel = +e.target.value; cvSt.line = 0; cvSide(); cvToolbar(); cvRebuild(false); cvDetail(); };
  $('#cv-pv').onclick = () => cvJump(-1); $('#cv-nx').onclick = () => cvJump(1);
  $('#cv-q').oninput = e => { cvSt.q = e.target.value; cvSt.hitIdx = -1; cvSearchRun(false); };
  $('#cv-q').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); cvSearchRun(true); } };
  $('#cv-mini').onclick = e => { const b = e.currentTarget.getBoundingClientRect(); sc.scrollTop = (e.clientY - b.top) / b.height * (cvSt.view.rows.length * CV_RH) - sc.clientHeight / 2; };
  sc.onkeydown = e => { if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { const rows = cvSt.view.rows, i = rows.indexOf(cvSt.line) + (e.key === 'ArrowDown' ? 1 : -1); if (i >= 0 && i < rows.length) { e.preventDefault(); cvSelect(rows[i], true); } } };
}
document.addEventListener('keydown', e => { if (curTab === 'config' && e.key === 'F8') { e.preventDefault(); cvJump(e.shiftKey ? -1 : 1); } });
window.addEventListener('resize', () => { if (curTab === 'config') cvPaint(); });
// opened from elsewhere (e.g. a finding): show the line in the config
function cvShow(file, line) {
  const i = CV.findIndex(c => c.file === file); if (i < 0) return; cvSt.sel = i; cvSt.flt = 'all'; showTab('config'); cvSide(); cvToolbar(); cvRebuild(false); cvSelect(line, true);
}
