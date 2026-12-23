// Syntax colours of a config line; shared by the config tab and the restore view (needs D.meta.parse)
const cvFam = new Set(D.meta.parse.families), cvOne = new Set(D.meta.parse.one_word);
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
