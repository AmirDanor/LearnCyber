registerLesson({
  id: 'xss', track: 'web', order: 6, level: 'Intermediate', minutes: 45, prereq: 'sqli',
  title: 'XSS, CSRF & Browser Security Model',
  summary: 'Same-origin policy, the three XSS types, context-aware output encoding, CSP, and CSRF defenses.',
  sections: [
    { h: 'The browser security model', html: `
      <p>An <b>origin</b> is scheme + host + port. The <b>same-origin policy</b> stops script from origin A reading responses of origin B. It does <em>not</em> stop A from <em>sending</em> requests to B (that is why CSRF exists), and cookies are scoped by domain/path, not origin.</p>
      <p>XSS is the bug that <b>defeats the SOP from inside</b>: attacker-controlled script runs in the victim origin, so it can read the DOM, call APIs as the user, and steal anything not protected by <code>HttpOnly</code>.</p>` },
    { h: 'XSS types and contexts', html: `
      <table><tr><th>Type</th><th>Flow</th></tr>
      <tr><td>Reflected</td><td>Payload in the request is echoed in the response</td></tr>
      <tr><td>Stored</td><td>Payload saved (comment, profile) and served to others, highest impact</td></tr>
      <tr><td>DOM-based</td><td>Client JS moves a source (<code>location.hash</code>) into a sink (<code>innerHTML</code>, <code>eval</code>, <code>document.write</code>)</td></tr></table>
      <p><b>Context decides the payload.</b> The same input needs different breakouts:</p>
<pre><code>&lt;p&gt;USER&lt;/p&gt;                         → &lt;img src=x onerror=...&gt;     (HTML body: open a tag)
&lt;input value="USER"&gt;                 → " autofocus onfocus=...      (attribute: close the quote)
&lt;script&gt;var n = 'USER';&lt;/script&gt;      → ';...;//                     (JS string: break out of it)
&lt;a href="USER"&gt;                       → javascript:...               (URL: scheme)</code></pre>
      <p>Prove impact harmlessly in testing: <code>alert(document.domain)</code> or <code>print()</code>. Do not exfiltrate real sessions.</p>
      <h3>Defense</h3>
      <ul><li><b>Output-encode for the context</b> (HTML-escape in templates; modern frameworks do this by default; danger = <code>dangerouslySetInnerHTML</code>, <code>v-html</code>, <code>|safe</code>, <code>Html.Raw</code>).</li>
      <li><b>CSP</b> as a second layer: <code>Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-RANDOM'; object-src 'none'; base-uri 'none'</code>. Avoid <code>'unsafe-inline'</code>.</li>
      <li>Cookies: <code>HttpOnly; Secure; SameSite=Lax</code>. Sanitize rich text with DOMPurify, not regexes.</li>
      <li>Use <code>textContent</code>, not <code>innerHTML</code>, on the client.</li></ul>` },
    { h: 'CSRF', html: `
      <p>The browser attaches cookies to cross-site requests automatically. If <code>POST /transfer</code> is authorized by the cookie alone, any page can make the victim's browser send it.</p>
<pre><code>&lt;form action="https://bank.example/transfer" method="POST"&gt;
  &lt;input name="to" value="attacker"&gt;&lt;input name="amount" value="1000"&gt;
&lt;/form&gt;&lt;script&gt;document.forms[0].submit()&lt;/script&gt;</code></pre>
      <p>Defenses, in order: <code>SameSite=Lax/Strict</code> cookies (default Lax in modern browsers), anti-CSRF tokens (synchronizer or double-submit), custom headers on APIs plus strict CORS, re-auth for sensitive actions. Note: JSON APIs with bearer tokens in headers (not cookies) are not CSRF-able.</p>
      <p><b>CORS</b> misconfig is the related footgun: reflecting any <code>Origin</code> with <code>Access-Control-Allow-Credentials: true</code> hands cross-origin read access to attackers.</p>` },
  ],
  quiz: [
    { q: 'HttpOnly on a session cookie prevents:', options: ['CSRF', 'JavaScript reading the cookie via document.cookie', 'The cookie being sent over HTTP', 'XSS execution'], answer: 1, why: 'XSS still runs and can act as the user through requests; it just cannot read that cookie.' },
    { q: 'The correct fix for reflected XSS in a template is:', options: ['Blocklist the word script', 'Context-aware output encoding (plus CSP)', 'Use POST instead of GET', 'Lowercase the input'], answer: 1, why: 'Blocklists are bypassed (event handlers, SVG, encodings). Encoding on output is structural.' },
    { q: 'Why is a JSON API authenticated by an Authorization header generally not CSRF-able?', options: ['JSON is encrypted', 'Browsers do not auto-attach custom headers to cross-site requests', 'CORS is disabled', 'It uses HTTPS'], answer: 1, why: 'Cross-site forms and images cannot set Authorization. Cookie-auth is what makes CSRF possible.' },
  ],
  challenge: {
    title: 'Break out of the attribute',
    brief: `<p>The search page renders your input like this: <code>&lt;input value="YOUR_INPUT"&gt;</code> and escapes only angle brackets. Craft input that would run script (an <code>on…=</code> event handler in the same tag). The simulator shows the resulting HTML and tells you when the payload breaks out. Submit the flag it reveals.</p>`,
    hint: 'Close the value with a double quote, then add an attribute such as autofocus onfocus=alert(1) (no angle brackets needed).',
    mount(el, solve) {
      const flag = 'FLAG{context_is_everything}';
      el.insertAdjacentHTML('beforeend', `<div class="row"><input class="txt" id="x" placeholder="payload"><button class="btn" id="go">Render</button></div><div class="out" id="html">—</div><div class="out" id="v">—</div>`);
      el.querySelector('#go').onclick = () => {
        const raw = el.querySelector('#x').value, enc = raw.replace(/</g, '&lt;').replace(/>/g, '&gt;');
        const html = `<input value="${enc}">`;
        el.querySelector('#html').textContent = html;
        const broke = /^[^"]*"[^<>]*\s(on\w+)\s*=\s*\S+/i.test(enc);
        el.querySelector('#v').innerHTML = broke ? `<span class="good">Parsed as a second attribute with an event handler, script would run.</span>\n${flag}` : '<span class="dim">Still inert data inside the value attribute.</span>';
      };
      W.flagBox(el, flag, solve);
    },
  },
});
