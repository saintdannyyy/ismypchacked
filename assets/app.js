/* ismypchacked - page logic. No frameworks, no trackers, nothing leaves the browser. */
{
  /* ====== Fill these in before you deploy ====== */
  const CONFIG = {
    siteUrl: 'https://ismypchacked.netlify.app/',
    whatsapp: 'https://whatsapp.com/channel/0029VaCyo55FCCoMDq3Ae33L',
    social: 'https://www.tiktok.com/@saintdannyyy',
    github: 'https://github.com/saintdannyyy/ismypchacked',
    videoEmbed: ''                      // e.g. 'https://www.youtube.com/embed/VIDEO_ID'
  };

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const store = {
    get(k, d) { try { const v = localStorage.getItem('impch-' + k); return v ? JSON.parse(v) : d; } catch { return d; } },
    set(k, v) { try { localStorage.setItem('impch-' + k, JSON.stringify(v)); } catch {} }
  };
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- Links from CONFIG ---------- */
  for (const a of $$('[data-link]')) {
    const url = CONFIG[a.dataset.link];
    if (url) { a.href = url; a.target = '_blank'; a.rel = 'noopener'; }
  }
  if (CONFIG.videoEmbed) {
    const v = $('#videoSlot');
    v.textContent = '';
    const f = document.createElement('iframe');
    f.src = CONFIG.videoEmbed; f.title = 'The ismypchacked story'; f.loading = 'lazy';
    f.allow = 'accelerometer; encrypted-media; gyroscope; picture-in-picture'; f.allowFullscreen = true;
    v.appendChild(f);
  }

  /* ---------- Snackbar + copy ---------- */
  let snackTimer;
  function snack(msg) {
    $('#snackText').textContent = msg;
    $('#snack').classList.add('show');
    clearTimeout(snackTimer);
    snackTimer = setTimeout(() => $('#snack').classList.remove('show'), 2600);
  }
  async function copyText(text, label = 'Copied') {
    try { await navigator.clipboard.writeText(text); snack(label); }
    catch {
      const t = document.createElement('textarea'); t.value = text; t.style.position = 'fixed'; t.style.opacity = '0';
      document.body.appendChild(t); t.select();
      let ok = false; try { ok = document.execCommand('copy'); } catch {}
      t.remove(); snack(ok ? label : 'Select the text and press Ctrl+C');
    }
  }
  document.addEventListener('click', e => {
    const c = e.target.closest('[data-copy]');
    if (c) { const el = document.getElementById(c.dataset.copy); if (el) copyText(el.textContent, c.dataset.label || 'Copied to clipboard'); }
    const x = e.target.closest('[data-expand]');
    if (x) {
      const box = document.getElementById(x.dataset.expand); const open = box.classList.toggle('open');
      x.querySelector('.icon').textContent = open ? 'expand_less' : 'expand_more';
      x.lastChild.textContent = open ? 'Collapse' : 'Expand';
    }
  });

  /* ---------- Theme ---------- */
  const root = document.documentElement;
  const isDark = () => root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  const syncThemeIcon = () => { $('#themeIcon').textContent = isDark() ? 'light_mode' : 'dark_mode'; };
  syncThemeIcon();
  $('#themeBtn').addEventListener('click', () => {
    root.dataset.theme = isDark() ? 'light' : 'dark';
    try { localStorage.setItem('impch-theme', root.dataset.theme); } catch {}
    syncThemeIcon();
  });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', syncThemeIcon);

  /* ---------- App bar, active nav, FAB, reveal ---------- */
  const bar = $('#appbar'), fab = $('#fab');
  const onScroll = () => { const y = scrollY; bar.classList.toggle('scrolled', y > 8); fab.classList.toggle('show', y > 900); };
  addEventListener('scroll', onScroll, { passive: true }); onScroll();
  fab.addEventListener('click', () => scrollTo({ top: 0, behavior: reduced ? 'auto' : 'smooth' }));
  const navLinks = $$('.nav a');
  const navObs = new IntersectionObserver(es => {
    for (const en of es) if (en.isIntersecting) navLinks.forEach(a => a.classList.toggle('on', a.getAttribute('href') === '#' + en.target.id));
  }, { rootMargin: '-45% 0px -50% 0px' });
  ['quiz', 'how', 'tools', 'report', 'case', 'faq'].forEach(id => { const s = document.getElementById(id); if (s) navObs.observe(s); });
  const revealObs = new IntersectionObserver(es => {
    for (const en of es) if (en.isIntersecting) { en.target.classList.add('in'); revealObs.unobserve(en.target); }
  }, { rootMargin: '0px 0px -8% 0px' });
  $$('.reveal').forEach(el => revealObs.observe(el));

  /* ---------- Hero: morphing M3 Expressive shape + gauge ---------- */
  {
    const blob = $('#blob'), ring = $('#blobRing');
    const shapes = [{ n: 9, a: .055 }, { n: 6, a: .11 }, { n: 12, a: .035 }, { n: 4, a: .09 }];
    const N = 180, C = 200;
    const pathAt = (R, sA, sB, k, rot) => {
      let d = '';
      for (let i = 0; i <= N; i++) {
        const th = (i / N) * Math.PI * 2;
        const ra = 1 + sA.a * Math.cos(sA.n * (th + rot));
        const rb = 1 + sB.a * Math.cos(sB.n * (th + rot));
        const r = R * (ra * (1 - k) + rb * k);
        d += (i ? 'L' : 'M') + (C + r * Math.cos(th)).toFixed(1) + ',' + (C + r * Math.sin(th)).toFixed(1);
      }
      return d + 'Z';
    };
    let t0 = performance.now();
    const frame = now => {
      const t = (now - t0) / 1000;
      const seg = 3.2, i = Math.floor(t / seg) % shapes.length, j = (i + 1) % shapes.length;
      const p = (t % seg) / seg, k = p < .55 ? 0 : (1 - Math.cos(((p - .55) / .45) * Math.PI)) / 2;
      blob.setAttribute('d', pathAt(168, shapes[i], shapes[j], k, t * .12));
      ring.setAttribute('d', pathAt(192, shapes[j], shapes[i], k, -t * .08));
      if (!reduced) requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
    const g = $('#gauge'); const L = 2 * Math.PI * 26;
    setTimeout(() => g.style.strokeDashoffset = String(L * (1 - .7)), 300);
    if (!reduced) {
      const cpu = $('#tmCpu');
      setInterval(() => { const v = 64 + Math.round(Math.random() * 9); cpu.textContent = v + '%'; g.style.strokeDashoffset = String(L * (1 - v / 100)); }, 1600);
    }
  }

  /* ---------- Risk quiz ---------- */
  {
    const Q = [
      { id: 'crack', w: 4, t: 'cracked software', q: 'Have you ever installed cracked or "free" paid software?', s: 'Adobe, Office, games, video editors, IDM, repacks, keygens.' },
      { id: 'kms', w: 2, t: 'an activator', q: 'Have you used a Windows or Office activator?', s: 'KMSpico, KMSAuto, "irm ... | iex" activation scripts.' },
      { id: 'idle', w: 2, t: 'slow or hot at idle', q: 'Is the PC slow or hot even when nothing is open?' },
      { id: 'fans', w: 2, t: 'fans at idle', q: 'Do the fans run loud when you are not doing anything?' },
      { id: 'ram', w: 2, t: 'high RAM', q: 'Is RAM usually above 80% with just a browser open?' },
      { id: 'proc', w: 3, t: 'a Windows process hogging resources', q: 'Have you seen cmd.exe, svchost.exe or conhost.exe using lots of RAM or CPU?', s: 'Task Manager, Details tab.' },
      { id: 'battery', w: 1, t: 'battery drain', q: 'Does the battery drain much faster than it used to?' },
      { id: 'defender', w: 2, t: 'Defender off or odd exclusions', q: 'Has Defender been switched off, or do you have exclusions you don\'t remember adding?' },
      { id: 'agent', w: 0, q: 'Do you use Claude Code or the Claude desktop app?', s: 'Doesn\'t change your score. Picks the best way to check.' }
    ];
    const answers = store.get('quiz', {});
    const opts = [['yes', 'Yes'], ['no', 'No'], ['unsure', 'Not sure']];
    $('#qList').innerHTML = Q.map(x => `<li class="q" data-id="${x.id}"><p>${esc(x.q)}${x.s ? `<small>${esc(x.s)}</small>` : ''}</p>
      <div class="seg" role="group" aria-label="${esc(x.q)}">${opts.map(([v, l]) => `<button type="button" data-v="${v}" aria-pressed="false"><span class="icon">${v === 'unsure' ? 'help' : v === 'no' ? 'close' : 'check'}</span>${l}</button>`).join('')}</div></li>`).join('');
    const max = Q.reduce((s, x) => s + x.w, 0);
    function render() {
      for (const li of $$('#qList .q')) {
        const a = answers[li.dataset.id];
        li.classList.toggle('answered', !!a);
        for (const b of $$('button', li)) b.setAttribute('aria-pressed', String(b.dataset.v === a));
      }
      const scored = Q.filter(x => x.w);
      const done = scored.filter(x => answers[x.id]).length;
      const unsure = scored.filter(x => answers[x.id] === 'unsure').length;
      const yes = scored.filter(x => answers[x.id] === 'yes');
      // Only a "Yes" adds risk. "Not sure" is not evidence either way.
      const pts = yes.reduce((s, x) => s + x.w, 0);
      const pct = Math.round(100 * pts / max);
      const res = $('#qResult'); res.classList.remove('low', 'mid', 'high', 'unknown');
      const go = $('#qGo'), goText = $('#qGoText');
      const agent = answers.agent === 'yes';
      const path = agent ? ' Best path for you: Agent mode with Claude Code.' : ' Best path for you: the read-only scanner.';
      goText.textContent = agent ? 'Open Agent mode' : 'Open the scanner';
      go.dataset.tab = agent ? 'agent' : 'scan';
      if (!done) { $('#qScore').textContent = '\u2013'; $('#qMeter').style.width = '0'; $('#qText').textContent = 'Answer the questions to see your result.'; goText.textContent = 'Choose a check'; delete go.dataset.tab; return; }
      if (unsure >= 3 && !yes.length) {
        res.classList.add('unknown'); $('#qScore').textContent = 'Can\'t tell'; $('#qMeter').style.width = '0';
        $('#qText').textContent = `You're not sure about ${unsure} of the signs, so a guess wouldn't mean much. A scan answers it properly in about a minute.` + path;
        return;
      }
      $('#qMeter').style.width = Math.max(4, pct) + '%';
      let level, text;
      if (pct < 25 && answers.crack === 'yes') { level = 'mid'; text = 'Medium risk. Cracked software is the #1 way miners and stealers get in, even when the PC seems fine. Run a check.'; }
      else if (pct < 25 && yes.length) { level = 'low'; text = 'Low risk. One small sign on its own usually means nothing, but a 1-minute scan settles it.'; }
      else if (pct < 25) { level = 'low'; text = 'Low risk. Nothing you said points to malware, but a 1-minute scan is a cheap way to be sure.'; }
      else if (pct < 55) { level = 'mid'; text = 'Medium risk. Some of these signs match how miners behave. Run a check today.'; }
      else { level = 'high'; text = 'High risk. Your answers match the real infection on this site closely. Check now, and don\'t log in to banking on this PC until you have.'; }
      res.classList.add(level);
      $('#qScore').textContent = { low: 'Low', mid: 'Medium', high: 'High' }[level];
      if (yes.length) text += ' Based on: ' + yes.map(x => x.t).join(', ') + '.';
      if (unsure) text += ` ${unsure} "not sure" answer${unsure > 1 ? 's' : ''} didn't count.`;
      if (done < scored.length) text += ` (${scored.length - done} question${scored.length - done > 1 ? 's' : ''} left.)`;
      $('#qText').textContent = text + path;
    }
    $('#qList').addEventListener('click', e => {
      const b = e.target.closest('button[data-v]'); if (!b) return;
      const id = b.closest('.q').dataset.id;
      answers[id] = answers[id] === b.dataset.v ? undefined : b.dataset.v;
      if (!answers[id]) delete answers[id];
      store.set('quiz', answers); render();
    });
    $('#qReset').addEventListener('click', () => { for (const k in answers) delete answers[k]; store.set('quiz', answers); render(); });
    $('#qGo').addEventListener('click', () => { if ($('#qGo').dataset.tab) selectTab($('#qGo').dataset.tab); });
    render();
  }

  /* ---------- Tabs ---------- */
  const tabs = $$('[role=tab]');
  function selectTab(name, focus) {
    for (const t of tabs) {
      const on = t.id === 'tab-' + name;
      t.setAttribute('aria-selected', String(on)); t.tabIndex = on ? 0 : -1;
      document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
      if (on && focus) t.focus();
    }
    store.set('tab', name);
  }
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => selectTab(t.id.slice(4)));
    t.addEventListener('keydown', e => {
      const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
      if (d) { e.preventDefault(); selectTab(tabs[(i + d + tabs.length) % tabs.length].id.slice(4), true); }
    });
  });
  selectTab(store.get('tab', 'agent'));

  /* ---------- Chip groups (single choice) ---------- */
  function chipGroup(el, onChange) {
    el.addEventListener('click', e => {
      const b = e.target.closest('.chip'); if (!b) return;
      for (const c of $$('.chip', el)) c.setAttribute('aria-pressed', String(c === b));
      onChange(b.dataset.v);
    });
    return () => $('.chip[aria-pressed=true]', el)?.dataset.v;
  }

  /* ---------- Agent prompt ---------- */
  {
    const getMode = chipGroup($('#agentMode'), () => draw());
    const draw = () => { $('#agentPrompt').textContent = PROMPTS.agentPrompt(getMode(), 'all'); };
    draw();
  }

  /* ---------- Scanner: checks list, source viewer, live hash ---------- */
  {
    const checks = [
      ['memory', 'Windows programs using unusual RAM/CPU (injected miners)'],
      ['schedule', 'Scheduled tasks: hidden, high-privilege, Windows-sounding names'],
      ['restart_alt', 'Startup entries and Startup folders'],
      ['tune', 'Services and kernel drivers in user folders, WinRing0'],
      ['bug_report', 'Program hijacks (IFEO), WMI persistence, KMS activators'],
      ['shield', 'Defender status, threat history and exclusions'],
      ['wifi_off', 'Network connections, hosts file, DNS cache'],
      ['description', 'Fake documents/images next to programs, padded files'],
      ['fingerprint', 'DLL sideloading and fake Windows files'],
      ['flag', 'Cracked-software traces and download-and-run commands'],
      ['gpp_bad', 'Known malware paths, task names and SHA-256 hashes']
    ];
    $('#scanChecks').innerHTML = checks.map(([i, t]) => `<li><span class="icon" style="font-size:20px;color:var(--primary)">${i}</span>${esc(t)}</li>`).join('');
    (async () => {
      try {
        const r = await fetch('scan/scan.ps1', { cache: 'no-cache' });
        if (!r.ok) throw new Error(r.status);
        const buf = await r.arrayBuffer();
        const text = new TextDecoder().decode(buf);
        const pre = $('#srcCode'); pre.textContent = '';
        const frag = document.createDocumentFragment();
        for (const line of text.replace(/\r/g, '').split('\n')) { const s = document.createElement('span'); s.className = 'ln'; s.textContent = line || ' '; frag.appendChild(s); }
        pre.appendChild(frag);
        let live = '';
        if (crypto.subtle) live = [...new Uint8Array(await crypto.subtle.digest('SHA-256', buf))].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
        let published = '';
        try { const h = await fetch('scan/scan.ps1.sha256', { cache: 'no-cache' }); if (h.ok) published = ((await h.text()).match(/[0-9a-f]{64}/i) || [''])[0].toUpperCase(); } catch {}
        $('#sha').textContent = published || live || 'unavailable';
        const chk = $('#shaCheck');
        if (published && live) chk.innerHTML = published === live
          ? '<span class="sev green"><span class="icon">check</span>Matches the file this site is serving right now</span>'
          : '<span class="sev red"><span class="icon">close</span>Mismatch: the published hash and the served file differ. Don\'t run it.</span>';
      } catch {
        $('#srcCode').textContent = 'Could not load scan.ps1 here. Open it from the GitHub repo instead.';
        $('#sha').textContent = 'See scan.ps1.sha256 in the repo';
      }
    })();
  }

  /* ---------- Manual checklist ---------- */
  {
    const M = [
      { t: 'Task Manager: who is using your RAM and CPU?', h: 'Press Ctrl+Shift+Esc, open Details, then sort by Memory and by CPU. Wait a minute with nothing open.',
        n: 'Browsers, editors and games at the top. cmd.exe and conhost.exe use a few MB.', s: 'cmd.exe, conhost.exe, svchost.exe, notepad.exe or rundll32.exe using hundreds of MB or 20%+ CPU with nothing running.' },
      { t: 'Startup apps', h: 'Task Manager, Startup apps tab. Right-click a column header and add "Command line".',
        n: 'Apps you know: OneDrive, Teams, audio and touchpad tools from your laptop maker.', s: 'Unknown names, Windows-sounding names, or anything running from AppData\\Local\\Temp or ProgramData.' },
      { t: 'Task Scheduler', h: 'Start menu, type Task Scheduler. Click "Task Scheduler Library" and look at each task\'s Actions tab and "Run with highest privileges".',
        n: 'Updaters from Google, Microsoft Edge, your laptop maker, Adobe (if you bought it).', s: 'Names like "Windows Service Task", "DTSWizard", "Updater" that run programs from AppData or ProgramData, especially hidden ones with highest privileges.' },
      { t: 'Defender exclusions', h: 'Windows Security, Virus & threat protection, Manage settings, then Exclusions, Add or remove exclusions.',
        n: 'Empty, or project/game folders you added yourself.', s: 'cmd.exe, powershell.exe, anything in C:\\Windows, whole drives, AppData/ProgramData folders, or .exe/.dll extensions.' },
      { t: 'Hidden program folders', h: 'Press Win+R and open each: %LOCALAPPDATA%, %APPDATA%, %PROGRAMDATA%, %TEMP%. Sort by Date modified.',
        n: 'Folders named after apps you installed.', s: 'Random names with .exe/.dll files inside, plus "documents" like .xlsx, .tif or .dat sitting next to them, or files hundreds of MB big.' },
      { t: 'Network connections', h: 'Start menu, type Resource Monitor, open the Network tab, expand TCP Connections.',
        n: 'Browsers, chat apps and updaters talking on port 443.', s: 'cmd.exe, rundll32.exe or an unknown program connected out, or ports like 85, 3333, 4444, 5555, 14444.' },
      { t: 'Downloads and Desktop', h: 'Look through Downloads and Desktop for installers you got from download sites.',
        n: 'Installers from official websites.', s: 'Anything named crack, keygen, patch, activator, repack, getintopc, "Setup_Install", or a "pre-activated" app.' },
      { t: 'Defender full and Offline scans', h: 'Windows Security, Virus & threat protection, Scan options. Run "Full scan", then "Microsoft Defender Offline scan" (it restarts the PC).',
        n: 'No threats found, and Protection history is clean.', s: 'Threats found, or the same threat detected again and again (something keeps reinstalling it).' }
    ];
    const state = store.get('manual', {});
    $('#manualList').innerHTML = M.map((x, i) => `<li data-i="${i}">
      <div class="check-head"><button class="tick" type="button" aria-label="Mark step ${i + 1} done"><span class="icon">check</span></button><div><h4>${i + 1}. ${esc(x.t)}</h4></div></div>
      <div class="check-body"><p>${esc(x.h)}</p>
        <div class="nvs"><div class="n"><b><span class="icon">check_circle</span>Normal</b>${esc(x.n)}</div><div class="s"><b><span class="icon">error</span>Suspicious</b>${esc(x.s)}</div></div>
        <div class="flag-row"><button class="chip" type="button" data-flag aria-pressed="false"><span class="icon">flag</span>I saw something suspicious here</button></div></div></li>`).join('');
    function render() {
      let done = 0, flagged = 0;
      for (const li of $$('#manualList > li')) {
        const s = state[li.dataset.i] || {};
        li.classList.toggle('done', !!s.d); li.classList.toggle('flagged', !!s.f);
        $('[data-flag]', li).setAttribute('aria-pressed', String(!!s.f));
        $('.tick', li).setAttribute('aria-pressed', String(!!s.d));
        done += s.d ? 1 : 0; flagged += s.f ? 1 : 0;
      }
      $('#manualBar').style.width = (100 * done / M.length) + '%';
      $('#manualCount').textContent = `${done} / ${M.length}`;
      const card = $('#manualResult'); card.className = 'checklist-result card';
      let msg;
      if (flagged) { card.classList.add('elev'); card.style.background = 'var(--tertiary-container)'; card.style.color = 'var(--on-tertiary-container)';
        msg = `You flagged ${flagged} step${flagged > 1 ? 's' : ''}. Don't delete anything yet: run the scanner or Agent mode to confirm what it is, then follow the cleanup guide below.`; }
      else if (done === M.length) { card.style.background = 'var(--good-container)'; card.style.color = 'var(--on-good-container)';
        msg = 'All 8 steps done and nothing flagged. Looking good. Re-check every few months, and any time the PC suddenly slows down.'; }
      else { card.style.background = ''; card.style.color = ''; msg = done ? `${M.length - done} step${M.length - done > 1 ? 's' : ''} to go. Nothing flagged so far.` : 'Work through the steps. Your result appears here.'; }
      $('#manualText').textContent = msg;
    }
    $('#manualList').addEventListener('click', e => {
      const li = e.target.closest('li[data-i]'); if (!li) return;
      const s = state[li.dataset.i] = state[li.dataset.i] || {};
      if (e.target.closest('.tick')) s.d = !s.d;
      else if (e.target.closest('[data-flag]')) { s.f = !s.f; if (s.f) s.d = true; }
      else return;
      store.set('manual', state); render();
    });
    $('#manualReset').addEventListener('click', () => { for (const k in state) delete state[k]; store.set('manual', state); render(); });
    render();
  }

  /* ---------- Prompt builder ---------- */
  {
    const sel = { tool: 'claude-code', mode: 'deep', focus: 'all' };
    const names = { 'claude-code': 'Claude Code', claude: 'Claude', chatgpt: 'ChatGPT', gemini: 'Gemini' };
    const rep = $('#bReport');
    const draw = () => {
      const agent = sel.tool === 'claude-code';
      rep.disabled = agent; if (agent) rep.checked = false;
      const haveReport = rep.checked;
      $('#bOut').textContent = PROMPTS.build({ ...sel, haveReport });
      $('#bTitle').textContent = agent ? 'Claude Code prompt' : haveReport ? `Explain-my-report prompt for ${names[sel.tool]}` : `Guided check prompt for ${names[sel.tool]}`;
      $('#bHint').textContent = agent ? 'Claude Code runs the checks itself, so no report is needed.'
        : haveReport ? 'Paste the contents of ismypchacked-report.txt where it says, then send.'
        : `${names[sel.tool]} can't see your PC. It will give you one read-only PowerShell command at a time; paste each result back.`;
      $('#bMode').style.opacity = haveReport ? .45 : 1; $('#bFocus').style.opacity = haveReport ? .45 : 1;
    };
    chipGroup($('#bTool'), v => { sel.tool = v; draw(); });
    chipGroup($('#bMode'), v => { sel.mode = v; draw(); });
    chipGroup($('#bFocus'), v => { sel.focus = v; draw(); });
    rep.addEventListener('change', draw);
    draw();
  }

  /* ---------- IOC lookup ---------- */
  {
    let IOCS = [];
    const tbody = $('#iocTable tbody');
    const TYPE = { sha256: 'SHA-256', domain: 'Domain', ip: 'IP', task: 'Task', path: 'Path', filename: 'File name', exclusion: 'Defender exclusion' };
    const norm = s => String(s).toLowerCase().trim()
      .replace(/^"|"$/g, '').replace(/\//g, '\\')
      .replace(/^[a-z]:\\users\\[^\\]+\\appdata\\local/, '%localappdata%')
      .replace(/^%userprofile%\\appdata\\local/, '%localappdata%')
      .replace(/^[a-z]:\\users\\[^\\]+\\appdata\\roaming/, '%appdata%')
      .replace(/^c:\\programdata/, 'c:\\programdata');
    function match(q) {
      const n = norm(q); if (n.length < 3) return [];
      return IOCS.filter(i => {
        const v = norm(i.value);
        if (i.type === 'sha256') return v === n;
        return v === n || v.includes(n) || n.includes(v) || n.endsWith('\\' + v) || (i.type === 'domain' && (n === v || n.endsWith('.' + v)));
      });
    }
    function show() {
      const q = $('#iocIn').value; const outEl = $('#iocOut');
      if (!q.trim()) { outEl.innerHTML = ''; return; }
      const hits = match(q);
      outEl.innerHTML = hits.length
        ? hits.map(h => `<div class="ioc-hit"><span class="sev red"><span class="icon fill">gpp_bad</span>Known indicator &middot; ${esc(TYPE[h.type] || h.type)}</span>
            <b style="margin-top:8px"><code>${esc(h.value)}</code> &middot; ${esc(h.family)}</b><p style="margin:6px 0 4px">${esc(h.description)}</p><p style="margin:0"><b>What to do:</b> ${esc(h.advice)}</p></div>`).join('')
        : `<div class="ioc-miss"><b>No known match.</b> Unknown doesn't mean safe: check its signature and location, or ask the agent to inspect it.</div>`;
    }
    $('#iocIn').addEventListener('input', show);
    $('#iocClear').addEventListener('click', () => { $('#iocIn').value = ''; show(); $('#iocIn').focus(); });
    fetch('assets/iocs.json', { cache: 'no-cache' }).then(r => r.json()).then(list => {
      IOCS = Array.isArray(list) ? list : [];
      tbody.innerHTML = IOCS.map(i => `<tr><td data-l="Type">${esc(TYPE[i.type] || i.type)}</td><td data-l="Indicator"><code>${esc(i.value)}</code></td><td data-l="Family">${esc(i.family)}</td><td data-l="What it is">${esc(i.description)}</td></tr>`).join('');
      tbody.addEventListener('click', e => { const c = e.target.closest('code'); if (c) { $('#iocIn').value = c.textContent; show(); } });
      show();
    }).catch(() => { tbody.innerHTML = '<tr><td colspan="4">Indicator list could not load. Open assets/iocs.json in the repo.</td></tr>'; });
  }

  /* ---------- Cleanup wizard ---------- */
  {
    const W = [
      { t: 'Cut it off from the internet', why: 'Stops the miner earning and a stealer sending data while you work.', easy: 'Ask Claude: "Block outbound traffic to the malicious IPs and domains you found, with a Windows Firewall rule and a hosts-file line. Show me the exact rule first."', manual: 'Windows Security, Firewall & network protection, Advanced settings, Outbound Rules, New Rule, Custom, block the remote IP. Or simply disconnect Wi-Fi until you finish.' },
      { t: 'Screenshot the evidence', why: 'You will want it if you report the source, and to compare after cleanup.', easy: 'Ask Claude to save its findings table to a text file on your Desktop.', manual: 'Screenshot Task Manager, the suspicious tasks and the Defender exclusions list (Win+Shift+S).' },
      { t: 'Disable malicious tasks and startup entries', why: 'If you delete files first, a task may restore them, or error loudly.', easy: 'Ask Claude: "Disable (don\'t delete yet) the malicious scheduled tasks and startup entries, then show me they\'re disabled."', manual: 'Task Scheduler: right-click each malicious task, Disable. Task Manager, Startup apps: Disable unknown entries.' },
      { t: 'End the infected processes', why: 'Files in use cannot be deleted. For injected Windows programs, end only the specific PID you found.', easy: 'Ask Claude to stop the exact process IDs it flagged, and confirm CPU drops afterwards.', manual: 'Task Manager, Details tab: right-click the exact PID, End task. Don\'t end every cmd.exe or svchost.exe!' },
      { t: 'Quarantine, then delete the files', why: 'Moving first gives you an undo if something legit was flagged by mistake.', easy: 'Ask Claude to move the malicious folders to a quarantine folder, verify nothing breaks, then wipe them with your approval.', manual: 'Delete the folders the tasks pointed to (e.g. %LOCALAPPDATA%\\Updates, C:\\ProgramData\\stermc). Then delete the disabled tasks.' },
      { t: 'Remove malicious Defender exclusions', why: 'Otherwise anything dropped in those places later is invisible to Defender.', easy: 'Ask Claude (admin needed) to list Defender exclusions and remove the ones the malware added.', manual: 'Windows Security, Virus & threat protection, Manage settings, Exclusions: remove anything you didn\'t add.' },
      { t: 'Run a full scan and an Offline scan', why: 'The Offline scan runs before Windows loads, where rootkits and locked files can\'t hide.', easy: 'Ask Claude to start a Defender full scan and tell you how to launch the Offline scan.', manual: 'Windows Security, Virus & threat protection, Scan options: Full scan, then Microsoft Defender Offline scan.' },
      { t: 'Change passwords from another device', why: 'A stealer may already have your saved browser passwords and session cookies. Removing it doesn\'t undo that.', easy: 'Do this one yourself on your phone: email first, then banking, socials and work accounts.', manual: 'From your phone: change passwords (email first), "sign out of all sessions" everywhere, and turn on 2-step verification.' },
      { t: 'Uninstall the cracked software', why: 'It was the way in. Keeping it means keeping the door open.', easy: 'Ask Claude to find cracked installers and activators and list them for you to remove.', manual: 'Settings, Apps: uninstall it. Delete the installer from Downloads. Use a legit or free alternative.' },
      { t: 'Re-scan and confirm green', why: 'Proves nothing is left and nothing reinstalled itself.', easy: 'Run the scanner again (or ask Claude to re-check everything it found).', manual: 'Run scan.ps1 again and check every red item is gone from the report that opens. Then share your green!' }
    ];
    const state = store.get('wizard', {});
    $('#wizList').innerHTML = W.map((x, i) => `<li data-i="${i}">
      <div class="check-head"><button class="tick" type="button" aria-label="Mark step ${i + 1} done"><span class="icon">check</span></button><div><h4>${i + 1}. ${esc(x.t)}</h4><small>${esc(x.why)}</small></div></div>
      <div class="check-body"><div class="ways"><div><b><span class="icon">smart_toy</span>Easy way (Claude Code)</b>${esc(x.easy)}</div><div><b><span class="icon">tune</span>Manual way</b>${esc(x.manual)}</div></div></div></li>`).join('');
    function render() {
      let done = 0;
      for (const li of $$('#wizList > li')) { const d = !!state[li.dataset.i]; li.classList.toggle('done', d); $('.tick', li).setAttribute('aria-pressed', String(d)); done += d ? 1 : 0; }
      $('#wizBar').style.width = (100 * done / W.length) + '%';
      $('#wizCount').textContent = `${done} / ${W.length}`;
    }
    $('#wizList').addEventListener('click', e => {
      const b = e.target.closest('.tick'); if (!b) return;
      const i = b.closest('li').dataset.i; state[i] = !state[i]; store.set('wizard', state); render();
      if (Object.values(state).filter(Boolean).length === W.length) snack('All 10 steps done. Now re-scan and share your green!');
    });
    $('#wizReset').addEventListener('click', () => { for (const k in state) delete state[k]; store.set('wizard', state); render(); });
    render();
  }
}
