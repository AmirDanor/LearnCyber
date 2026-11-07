registerLesson({
  id: 'auth', track: 'web', order: 7, level: 'Intermediate', minutes: 50, prereq: 'xss',
  title: 'Authentication, Sessions & JWT',
  summary: 'Password attacks, session handling flaws, and the JWT mistakes that keep appearing in real audits.',
  sections: [
    { h: 'Authentication weaknesses', html: `
      <table><tr><th>Attack</th><th>Idea</th><th>Defense</th></tr>
      <tr><td>Credential stuffing</td><td>Replay breached email/password pairs</td><td>MFA, breached-password checks, rate limits, bot detection</td></tr>
      <tr><td>Brute force / spraying</td><td>Many passwords on one user / one password on many users</td><td>Throttle per account <em>and</em> IP, lockout with care</td></tr>
      <tr><td>User enumeration</td><td>Different message/timing for valid vs invalid user</td><td>Uniform responses and timing</td></tr>
      <tr><td>Reset flaws</td><td>Predictable tokens, Host header poisoning, tokens not expiring</td><td>256-bit random, single-use, short TTL</td></tr>
      <tr><td>Default credentials</td><td>admin/admin on a forgotten service</td><td>Inventory, rotate, remove</td></tr></table>
<pre><code>hydra -l admin -P rockyou.txt ssh://10.0.0.7 -t 4           # lab VM only
ffuf -u http://t/login -X POST -d 'u=admin&amp;p=FUZZ' -w pw.txt -H 'Content-Type: application/x-www-form-urlencoded' -fr 'Invalid'</code></pre>` },
    { h: 'Sessions', html: `
      <p>After login, a bearer of the session id <em>is</em> the user. Review: id entropy, regenerate on login (session fixation), invalidate on logout server-side, cookie flags, idle/absolute timeouts, binding to anything sensible, concurrent session policy.</p>` },
    { h: 'JWT: structure and classic failures', html: `
      <p>A JWT is <code>base64url(header).base64url(payload).signature</code>. It is <b>signed, not encrypted</b>: anyone can read the payload. The server must verify the signature with a key and an <em>algorithm it chose</em>.</p>
<pre><code>python3 - &lt;&lt;'EOF'
import base64, json
b = lambda d: base64.urlsafe_b64encode(json.dumps(d,separators=(',',':')).encode()).rstrip(b'=').decode()
print(b({"alg":"none","typ":"JWT"}) + "." + b({"sub":"alice","role":"user"}) + ".")
EOF</code></pre>
      <table><tr><th>Flaw</th><th>Why it works</th></tr>
      <tr><td><code>alg: none</code> accepted</td><td>Library trusts the header's algorithm and skips verification</td></tr>
      <tr><td>RS256 → HS256 confusion</td><td>Server verifies HMAC using the <em>public</em> key as the secret</td></tr>
      <tr><td>Weak HMAC secret</td><td>Offline crack: <code>hashcat -m 16500 token.txt wordlist</code></td></tr>
      <tr><td><code>kid</code> / <code>jku</code> injection</td><td>Attacker influences which key is used or fetched</td></tr>
      <tr><td>No expiry / no revocation</td><td>Stolen token lives forever</td></tr></table>
      <p>Defense: pin the algorithm in verification code, use strong random secrets or asymmetric keys, short <code>exp</code>, validate <code>iss</code>/<code>aud</code>, keep tokens out of URLs, prefer server-side sessions unless you truly need stateless.</p>` },
  ],
  quiz: [
    { q: 'Why is "unknown user" vs "wrong password" an issue?', options: ['It annoys users', 'It lets attackers enumerate valid accounts', 'It breaks logging', 'It disables MFA'], answer: 1, why: 'Enumeration narrows spraying and phishing targets. Use one message and constant-time-ish behaviour.' },
    { q: 'A JWT payload contains "role":"user". Can a client read it?', options: ['No, it is encrypted', 'Yes, it is only base64url-encoded', 'Only with the secret', 'Only over HTTPS'], answer: 1, why: 'JWS is signed, not encrypted. Never put secrets in it.' },
    { q: 'The most robust library-level defense against alg confusion:', options: ['Accept whatever alg the header says', 'Server-side pinned allowed algorithm(s) and key', 'Longer tokens', 'Base64 twice'], answer: 1, why: 'The verifier, not the token, must decide the algorithm.' },
  ],
  challenge: {
    title: 'Become admin',
    brief: `<p>A toy API checks a bearer JWT. You hold a normal token below (role <code>user</code>). The server has the classic mistake of trusting the header's <code>alg</code>. Forge a token that makes you <code>admin</code> and send it. Use the Python snippet from the lesson or browser console (<code>btoa</code>).</p>`,
    hint: 'Header {"alg":"none","typ":"JWT"}, payload {"sub":"alice","role":"admin"}, empty signature (token ends with a dot). base64url = base64 with -_ and no = padding.',
    mount(el, solve) {
      const flag = 'FLAG{never_trust_the_header}';
      const tok = W.b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' })) + '.' + W.b64u(JSON.stringify({ sub: 'alice', role: 'user' })) + '.k9Qe3mT_fakeSignatureValue';
      el.insertAdjacentHTML('beforeend', `<p class="dim">Your token:</p><div class="out">${tok}</div><textarea class="txt" id="t" placeholder="paste forged token"></textarea><div class="row"><button class="btn" id="go">GET /admin</button></div><div class="out" id="r">—</div>`);
      el.querySelector('#go').onclick = () => {
        const r = el.querySelector('#r'); const parts = el.querySelector('#t').value.trim().split('.');
        try {
          if (parts.length !== 3) throw 0;
          const h = JSON.parse(W.b64uDec(parts[0])), p = JSON.parse(W.b64uDec(parts[1]));
          const valid = String(h.alg).toLowerCase() === 'none' ? parts[2] === '' : false; // HS256 secret unknown: cannot be forged here
          if (!valid) { r.innerHTML = '<span class="bad">401 invalid signature</span>'; return; }
          r.innerHTML = p.role === 'admin' ? `<span class="good">200 OK, welcome admin</span>\n${flag}` : '<span class="warnc">403 authenticated, but not admin</span>';
        } catch (e) { r.innerHTML = '<span class="bad">400 malformed token</span>'; }
      };
      W.flagBox(el, flag, solve);
    },
  },
});
