// Reusable challenge widgets.
window.W = {
  esc: s => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'),
  b64u: s => btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''),
  b64uDec: s => { s=s.replace(/-/g,'+').replace(/_/g,'/'); while(s.length%4) s+='='; return atob(s); },

  // Flag submission box. expected: string. Calls solve() when correct.
  flagBox(el, expected, solve) {
    const d = document.createElement('div');
    d.innerHTML = `<div class="row"><input class="txt" placeholder="FLAG{...}"><button class="btn">Submit flag</button></div><div class="out" hidden></div>`;
    const [inp, btn, out] = [d.querySelector('input'), d.querySelector('button'), d.querySelector('.out')];
    const go = () => {
      out.hidden = false;
      if (inp.value.trim().toLowerCase() === expected.toLowerCase()) { out.innerHTML = '<span class="good">✔ Correct. Challenge solved.</span>'; solve(); }
      else out.innerHTML = '<span class="bad">✘ Not the flag.</span>';
    };
    btn.onclick = go; inp.onkeydown = e => e.key === 'Enter' && go();
    el.appendChild(d);
  },

  // Fake shell. handler(cmd, api) -> string | undefined. api.print(html), api.prompt(str)
  terminal(el, { prompt = '$ ', banner = '', handler }) {
    const t = document.createElement('div'); t.className = 'term';
    t.innerHTML = `<div class="l dim">${W.esc(banner)}</div><div class="in"><span class="ps"></span><input spellcheck="false" autocomplete="off"></div>`;
    const inp = t.querySelector('input'), ps = t.querySelector('.ps'), row = t.querySelector('.in');
    const api = {
      prompt: p => { prompt = p; ps.textContent = p; },
      print: h => { const l = document.createElement('div'); l.className = 'l'; l.innerHTML = h; t.insertBefore(l, row); t.scrollTop = t.scrollHeight; },
    };
    api.prompt(prompt);
    inp.onkeydown = e => {
      if (e.key !== 'Enter') return;
      const c = inp.value; inp.value = '';
      api.print(`<span class="dim">${W.esc(prompt)}</span>${W.esc(c)}`);
      const r = handler(c.trim(), api);
      if (r) api.print(W.esc(r));
    };
    t.onclick = () => inp.focus();
    el.appendChild(t);
  },
};
