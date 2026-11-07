registerLesson({
  id: 'http', track: 'web', order: 4, level: 'Beginner', minutes: 45, prereq: 'packets',
  title: 'HTTP Attack Surface, Burp & Access Control',
  summary: 'The proxy workflow, mapping an app, and the number-one bug class: broken access control (IDOR).',
  sections: [
    { h: 'The proxy workflow', html: `
      <p>Every web test starts with an intercepting proxy between your browser and the app: <b>Burp Suite</b> (Community is enough), <b>OWASP ZAP</b>, or <b>mitmproxy</b> (scriptable, Python, great for you). You see and edit every request; the browser UI is just one client of many.</p>
<pre><code>mitmproxy --listen-port 8082          # then set browser proxy, install its CA cert
curl -i -x http://127.0.0.1:8082 http://localhost:3000/rest/products/search?q=apple
curl -s -X PUT localhost:3000/api/users/7 -H 'Content-Type: application/json' -d '{"role":"admin"}'   # mass assignment probe</code></pre>
      <p>Mapping: browse the whole app with the proxy on, then review the sitemap. Collect every endpoint, parameter, header, cookie, and content type. Note what is client-side only (hidden fields, disabled buttons, JS checks): all of it is attacker-controlled.</p>
      <div class="callout tip"><b class="t">Core rule</b><p>The client is untrusted. Any check that exists only in the browser is a suggestion.</p></div>` },
    { h: 'Broken access control and IDOR', html: `
      <p>OWASP's #1 category for years. <b>IDOR</b> (Insecure Direct Object Reference): the app uses an identifier from the request to fetch an object but never checks that <em>you</em> may see it.</p>
<pre><code>GET /api/orders/1042      # your order, 200
GET /api/orders/1041      # someone else's order, also 200  ← bug</code></pre>
      <p>Variants: horizontal (other users' data), vertical (admin functions: <code>/admin</code>, <code>role</code> in a JSON body), <b>forced browsing</b>, HTTP-method swaps (<code>GET</code> blocked, <code>POST</code> allowed), path tricks (<code>/Admin</code>, <code>/admin/</code>, <code>//admin</code>), and <b>mass assignment</b> where the framework binds extra JSON fields onto the model.</p>
      <p>Testing technique: use <em>two accounts</em>. Replay account A's requests with account B's session. Burp's Autorize extension automates it. Fuzzing IDs with ffuf works; GUIDs are not security (they only make guessing harder, leaks elsewhere expose them).</p>
      <h3>Fix (what you would write)</h3>
<pre><code># every data access is authorized against the session principal
order = db.get(Order, order_id)
if order is None or order.owner_id != current_user.id:
    abort(404)             # 404, not 403: do not confirm existence</code></pre>
      <p>Centralize authorization (policy layer / middleware / row-level security) instead of sprinkling checks per handler.</p>` },
    { h: 'Other HTTP-level issues to test', html: `
      <table><tr><th>Area</th><th>Test</th></tr>
      <tr><td>Headers</td><td>Missing CSP, HSTS, <code>X-Content-Type-Options</code>; permissive CORS (<code>Access-Control-Allow-Origin: *</code> with credentials reflection)</td></tr>
      <tr><td>Methods</td><td><code>OPTIONS</code>, <code>PUT</code>, <code>DELETE</code>, <code>TRACE</code> on resources</td></tr>
      <tr><td>Host header</td><td>Password-reset poisoning via a controlled <code>Host</code>/<code>X-Forwarded-Host</code></td></tr>
      <tr><td>Verbose errors</td><td>Stack traces, framework versions, SQL errors leak internals</td></tr>
      <tr><td>Files</td><td><code>/.git/</code>, <code>.env</code>, backups (<code>.bak</code>, <code>~</code>), <code>/actuator</code>, <code>/swagger</code>, source maps</td></tr>
      <tr><td>SSRF</td><td>Any feature that fetches a URL (webhooks, image import, PDF render) may be pointed at <code>http://169.254.169.254/</code> (cloud metadata) or internal services</td></tr></table>
      <p>SSRF is why cloud devops matters here: IMDSv2 (token-required) and egress filtering are the defense; a leaked instance role credential is a classic pivot.</p>` },
  ],
  quiz: [
    { q: 'A page hides the Delete button for non-admins with CSS. The real defect is:', options: ['None, the UI hides it', 'The server must still authorize the DELETE request', 'CSS should use !important', 'Cookies should be HttpOnly'], answer: 1, why: 'Hidden UI is not access control. Replay the request directly.' },
    { q: 'Why return 404 instead of 403 for objects the user may not access?', options: ['It is faster', 'It avoids confirming the object exists', 'RFC requires it', 'Caching'], answer: 1, why: 'Reduces enumeration/oracle leakage.' },
    { q: 'Mass assignment means:', options: ['Many users share one password', 'Client-supplied fields are bound onto internal model attributes like role or isAdmin', 'Bulk SQL inserts', 'Assigning many IPs'], answer: 1, why: 'Frameworks that auto-bind JSON to models need explicit allow-lists.' },
  ],
  challenge: {
    title: 'Find the other order',
    brief: `<p>You are logged in as customer <b>#1042</b>. The toy API below returns orders by id with no ownership check. Find the order that contains the flag (hint: low ids belong to staff). Try paths like <code>/api/orders/1042</code>.</p>`,
    hint: 'Enumerate downward. Staff/admin orders tend to have tiny ids.',
    mount(el, solve) {
      const flag = 'FLAG{idor_means_no_authz}';
      const orders = id => id === 1042 ? { id, owner: 'you', item: 'USB cable' } : id === 7 ? { id, owner: 'admin', item: 'Server rack', note: flag } : id > 0 && id < 3000 ? { id, owner: 'user' + id, item: 'misc' } : null;
      el.insertAdjacentHTML('beforeend', `<div class="row"><span class="dim">GET</span><input class="txt" id="path" value="/api/orders/1042"><button class="btn" id="send">Send</button></div><div class="out" id="resp">—</div>`);
      el.querySelector('#send').onclick = () => {
        const m = el.querySelector('#path').value.trim().match(/^\/api\/orders\/(\d+)$/);
        const o = m && orders(+m[1]);
        el.querySelector('#resp').textContent = o ? '200 OK\n' + JSON.stringify(o, null, 2) : '404 Not Found';
      };
      W.flagBox(el, flag, solve);
    },
  },
});
