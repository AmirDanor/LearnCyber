(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const main = $('#main'), nav = $('#nav');
  const KEY = 'cyberlab-progress-v1';
  let prog = {};
  try { prog = JSON.parse(localStorage.getItem(KEY) || '{}'); } catch (e) {}
  const save = () => { try { localStorage.setItem(KEY, JSON.stringify(prog)); } catch (e) {} renderNav(); };
  const p = id => prog[id] || (prog[id] = {});
  const status = l => { const s = prog[l.id] || {}; const need = 1 + (l.challenge ? 1 : 0); const got = (s.quiz ? 1 : 0) + (s.challenge ? 1 : 0); return got === 0 ? '' : got >= need ? 'full' : 'half'; };

  const lessonsOf = t => LESSONS.filter(l => l.track === t.id).sort((a, b) => a.order - b.order);
  const ordered = () => TRACKS.flatMap(lessonsOf);

  function renderNav(filter = '') {
    const f = filter.toLowerCase();
    nav.innerHTML = '';
    const cur = (location.hash.match(/^#\/lesson\/(.+)$/) || [])[1];
    for (const t of TRACKS) {
      const ls = lessonsOf(t).filter(l => !f || (l.title + l.summary + t.title).toLowerCase().includes(f));
      if (!ls.length) continue;
      const done = lessonsOf(t).filter(l => status(l) === 'full').length;
      nav.insertAdjacentHTML('beforeend', `<div class="track-title"><span>${t.title}</span><span>${done}/${lessonsOf(t).length}</span></div>`);
      for (const l of ls) nav.insertAdjacentHTML('beforeend',
        `<a class="nav-item ${l.id === cur ? 'active' : ''}" href="#/lesson/${l.id}"><span class="num">${String(l.order).padStart(2, '0')}</span>${l.title}<span class="dot ${status(l)}"></span></a>`);
    }
  }

  function home() {
    const all = ordered(), done = all.filter(l => status(l) === 'full').length;
    const next = all.find(l => status(l) !== 'full');
    main.innerHTML = `
      <div class="hero">
        <div class="chip lvl">local · offline · self-paced</div>
        <h1>CyberLab</h1>
        <p class="lead">A hands-on security notebook for an engineer who already knows Linux, networking, Python, C and devops. Every lesson has the theory, the tooling, the attacker's view <em>and</em> the defender's fix, plus a lab that runs right here against a simulated target.</p>
        <div class="bar"><i style="width:${all.length ? done / all.length * 100 : 0}%"></i></div>
        <p class="dim">${done} / ${all.length} lessons complete ${next ? `· <a href="#/lesson/${next.id}">continue: ${next.title} →</a>` : ''}</p>
      </div>
      <div class="callout legal"><b class="t">Rules of engagement</b>
        <p>Everything here is for learning on systems you own or have written permission to test: your own VMs, intentionally vulnerable apps (see <a href="#/resources">Labs</a>), CTFs, bug-bounty programs within their scope. Unauthorized access is a crime almost everywhere. Practice the habit now: <b>scope first, permission in writing, then touch anything.</b></p></div>
      ${TRACKS.map(t => `<h2>${t.title}</h2><p class="dim">${t.blurb}</p><div class="grid">${lessonsOf(t).map(l => `
        <a class="tile" href="#/lesson/${l.id}"><h4>${String(l.order).padStart(2, '0')} · ${l.title} ${status(l) === 'full' ? '<span class="badge-done">✔</span>' : ''}</h4><p>${l.summary}</p>
        <div class="meta" style="margin:10px 0 0"><span class="chip lvl">${l.level}</span><span class="chip">${l.minutes} min</span>${l.challenge ? '<span class="chip">lab</span>' : ''}</div></a>`).join('')}</div>`).join('')}
      <div class="callout tip"><b class="t">Adding content</b><p>Drop a new <code>content/NN-topic.js</code> that calls <code>registerLesson({...})</code>, add one <code>&lt;script&gt;</code> line in <code>index.html</code>. New tracks go in <code>content/tracks.js</code>. See <code>README.md</code>.</p></div>`;
  }

  function resources() {
    main.innerHTML = `<h1>Labs &amp; resources</h1><p class="dim">Legal places to practice, grouped by what they train.</p>` +
      RESOURCES.map(g => `<h2>${g.group}</h2><table><tr><th>Name</th><th>What it is</th></tr>${g.items.map(i => `<tr><td><b>${i[0]}</b></td><td>${i[1]}</td></tr>`).join('')}</table>`).join('');
  }

  function lesson(id) {
    const l = LESSONS.find(x => x.id === id);
    if (!l) { main.innerHTML = '<h1>Not found</h1>'; return; }
    const seq = ordered(), i = seq.indexOf(l), prev = seq[i - 1], nxt = seq[i + 1];
    const t = TRACKS.find(x => x.id === l.track);
    main.innerHTML = `
      <div class="dim" style="font:13px var(--mono)">${t.title} / ${String(l.order).padStart(2, '0')}</div>
      <h1>${l.title}</h1>
      <div class="meta"><span class="chip lvl">${l.level}</span><span class="chip">${l.minutes} min</span>${l.prereq ? `<span class="chip">needs: ${l.prereq}</span>` : ''}</div>
      <p class="lead dim">${l.summary}</p>
      <div class="toc">${l.sections.map((s, k) => `<a href="#" data-k="${k}">${s.h}</a>`).join('')}${l.quiz ? '<a href="#" data-k="quiz">Quiz</a>' : ''}${l.challenge ? '<a href="#" data-k="lab">Lab</a>' : ''}</div>
      ${l.sections.map((s, k) => `<section id="s${k}"><h2>${s.h}</h2>${s.html}</section>`).join('')}
      ${l.quiz ? `<section id="quiz"><h2>Check yourself</h2><div id="qbox"></div></section>` : ''}
      ${l.challenge ? `<section id="lab"><h2>Lab: ${l.challenge.title}</h2><div class="card"><div>${l.challenge.brief}</div>
        ${l.challenge.hint ? `<details><summary class="dim">hint</summary><p>${l.challenge.hint}</p></details>` : ''}<div id="cbox"></div><p id="cdone" class="badge-done" ${p(l.id).challenge ? '' : 'hidden'}>✔ solved</p></div></section>` : ''}
      <div class="pager">${prev ? `<a class="btn ghost" href="#/lesson/${prev.id}">← ${prev.title}</a>` : '<span></span>'}${nxt ? `<a class="btn" href="#/lesson/${nxt.id}">${nxt.title} →</a>` : ''}</div>`;
    main.querySelectorAll('.toc a').forEach(a => a.onclick = e => { e.preventDefault(); const k = a.dataset.k; ($(k === 'quiz' ? '#quiz' : k === 'lab' ? '#lab' : '#s' + k)).scrollIntoView(); });
    main.querySelectorAll('pre').forEach(pre => { const b = document.createElement('button'); b.className = 'copy'; b.textContent = 'copy'; b.onclick = () => { navigator.clipboard && navigator.clipboard.writeText(pre.innerText.replace(/^copy\n?/, '')); b.textContent = 'ok'; setTimeout(() => b.textContent = 'copy', 900); }; pre.appendChild(b); });
    if (l.quiz) buildQuiz(l);
    if (l.challenge) l.challenge.mount($('#cbox'), () => { p(l.id).challenge = true; save(); $('#cdone').hidden = false; });
    renderNav(); window.scrollTo(0, 0);
  }

  function buildQuiz(l) {
    const box = $('#qbox'); let right = 0;
    l.quiz.forEach((q, qi) => {
      const d = document.createElement('div'); d.className = 'q';
      d.innerHTML = `<b>${qi + 1}. ${q.q}</b>` + q.options.map((o, oi) => `<label class="opt" data-i="${oi}">${o}</label>`).join('') + `<div class="why"><b>Why:</b> ${q.why}</div>`;
      let answered = false;
      d.querySelectorAll('.opt').forEach(o => o.onclick = () => {
        if (answered) return; answered = true;
        const ok = +o.dataset.i === q.answer; o.classList.add(ok ? 'ok' : 'no');
        d.querySelectorAll('.opt')[q.answer].classList.add('ok'); d.querySelector('.why').style.display = 'block';
        if (ok) right++;
        if (box.querySelectorAll('.why[style*="block"]').length === l.quiz.length) {
          const pass = right >= Math.ceil(l.quiz.length * .7);
          box.insertAdjacentHTML('beforeend', `<p class="${pass ? 'good' : 'bad'}"><b>${right}/${l.quiz.length}</b> — ${pass ? 'passed' : 'below 70%, re-read and reload the lesson to retry'}.</p>`);
          if (pass) { p(l.id).quiz = true; save(); }
        }
      });
      box.appendChild(d);
    });
  }

  function route() {
    const h = location.hash;
    if (h.startsWith('#/lesson/')) lesson(h.slice(9));
    else if (h === '#/resources') { resources(); renderNav(); }
    else { home(); renderNav(); }
  }
  addEventListener('hashchange', route);
  $('#search').oninput = e => renderNav(e.target.value);
  addEventListener('keydown', e => { if (e.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') { e.preventDefault(); $('#search').focus(); } });
  $('#reset').onclick = () => { if (confirm('Clear all saved progress?')) { prog = {}; save(); route(); } };
  route();
})();
