registerLesson({
  id: 'sqli', track: 'web', order: 5, level: 'Intermediate', minutes: 50, prereq: 'http',
  title: 'SQL Injection',
  summary: 'Why string-built queries break, how testers detect and confirm injection, and the actual fix.',
  sections: [
    { h: 'The root cause', html: `
      <p>Injection is always the same flaw: <b>data is concatenated into a command language, and the parser cannot tell where data ends and code begins.</b></p>
<pre><code># vulnerable
query = "SELECT * FROM users WHERE name = '" + name + "' AND pw = '" + pw + "'"

# name = admin'--     becomes:
SELECT * FROM users WHERE name = 'admin'--' AND pw = ''
# everything after -- is a comment, the password check disappeared</code></pre>
      <p>Same class, other interpreters: OS commands (<code>os.system("ping " + host)</code>), LDAP, NoSQL (<code>{"$ne": null}</code>), template engines (SSTI), XPath, header injection, log injection.</p>` },
    { h: 'Finding and confirming it', html: `
      <p>Detection is hypothesis testing. Send input that changes syntax and observe the <b>difference</b>:</p>
      <table><tr><th>Probe</th><th>Signal</th></tr>
      <tr><td><code>'</code></td><td>500 / SQL error: quote reached the parser (error-based)</td></tr>
      <tr><td><code>' AND '1'='1</code> vs <code>' AND '1'='2</code></td><td>Responses differ: boolean-based blind</td></tr>
      <tr><td><code>'; SELECT pg_sleep(5)--</code> (DB specific)</td><td>5 s delay: time-based blind</td></tr>
      <tr><td><code>' ORDER BY n--</code></td><td>Error at n = columns + 1: column count for UNION</td></tr></table>
      <p>Impact stages when exploitable: auth bypass → <b>UNION</b> extraction of other tables (<code>' UNION SELECT username,password FROM users--</code>) → reading metadata via <code>information_schema</code> → on some configs file read/write or command execution. In a pentest you stop at the <em>minimum proof</em> (e.g. database version, one row of a table you were pointed at), never dump real customer data.</p>
      <h3>Tooling</h3>
<pre><code>sqlmap -u 'http://localhost:8080/vulnerabilities/sqli/?id=1&Submit=Submit' --cookie='PHPSESSID=...;security=low' --batch --dbs
sqlmap -r request.txt --level 3 --risk 1     # request saved from Burp; start conservative</code></pre>
      <p>Use sqlmap to confirm and to learn; understand the manual payloads first, otherwise you cannot debug when it fails (WAFs, second-order injection, JSON bodies).</p>
      <div class="callout legal"><b class="t">Only your targets</b><p>Run sqlmap solely against DVWA/Juice Shop/your own apps or in-scope programs. It is loud and can modify data.</p></div>` },
    { h: 'The fix', html: `
      <p><b>Parameterized queries.</b> The SQL text and the values travel separately; the driver/DB never parses values as SQL.</p>
<pre><code># Python
cur.execute("SELECT * FROM users WHERE name = %s AND pw_hash = %s", (name, pw_hash))
// C# / ADO.NET
var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @n", conn);
cmd.Parameters.AddWithValue("@n", name);</code></pre>
      <ul><li>Identifiers (table/column/ORDER BY) cannot be parameterized: use an allow-list.</li>
      <li>ORMs are safe until you use raw-string escape hatches (<code>.FromSqlRaw</code>, <code>text()</code> with f-strings).</li>
      <li>Defense in depth: least-privileged DB account, no stacked admin rights, WAF as a speed bump only, hashed passwords (<a href="#/lesson/crypto">crypto lesson</a>).</li></ul>` },
  ],
  quiz: [
    { q: 'Why does escaping quotes by hand fail as a strategy?', options: ['It is slow', 'Encoding contexts, numeric fields, charsets and second-order paths make it unreliable; parameterization removes the problem', 'Quotes are required', 'Databases ignore escapes'], answer: 1, why: 'You must be right in every code path forever. Binding parameters is structural, not heuristic.' },
    { q: "A page returns different content for ' AND 1=1-- and ' AND 1=2--. This is:", options: ['XSS', 'Boolean-based blind SQL injection', 'CSRF', 'A cache bug'], answer: 1, why: 'The condition is evaluated by the database, and you observe its truth value.' },
    { q: 'You can parameterize which part of a query?', options: ['Table name', 'ORDER BY column', 'Values in WHERE', 'Keywords'], answer: 2, why: 'Only values. Identifiers need allow-lists.' },
  ],
  challenge: {
    title: 'Bypass the login',
    brief: `<p>A toy backend builds its query with string concatenation. The first user in the table is <code>admin</code>. Log in as admin <b>without</b> knowing the password. Then flip the "parameterized" switch to see the same payload fail.</p>`,
    hint: "Close the quote after admin, then comment out the rest: admin'--",
    mount(el, solve) {
      const flag = 'FLAG{quote_closed_logic_opened}';
      el.insertAdjacentHTML('beforeend', `
        <div class="row"><input class="txt" id="u" placeholder="username"><input class="txt" id="pw" placeholder="password"></div>
        <label class="dim"><input type="checkbox" id="par"> use parameterized query (the fix)</label>
        <div class="row"><button class="btn" id="go">Log in</button></div>
        <div class="out" id="q">query will appear here</div><div class="out" id="res">—</div>`);
      const users = [{ n: 'admin', p: 'zx9!Qv#2' }, { n: 'guest', p: 'guest' }];
      el.querySelector('#go').onclick = () => {
        const u = el.querySelector('#u').value, pw = el.querySelector('#pw').value, par = el.querySelector('#par').checked;
        const q = par ? `SELECT * FROM users WHERE name = ? AND pw = ?   -- params: [${JSON.stringify(u)}, ${JSON.stringify(pw)}]`
                      : `SELECT * FROM users WHERE name = '${u}' AND pw = '${pw}'`;
        el.querySelector('#q').textContent = q;
        let hit;
        if (par) hit = users.find(x => x.n === u && x.p === pw);
        else {
          // toy evaluator: handles comment-out and OR-true tautologies
          const m = u.match(/^([^']*)'\s*(--|#|\/\*)/);
          if (m) hit = users.find(x => x.n === m[1]);
          else if (/'\s*or\s*'?(\d+)'?\s*=\s*'?\1'?/i.test(u + "'") || /'\s*or\s+1\s*=\s*1/i.test(u)) hit = users[0];
          else hit = users.find(x => x.n === u && x.p === pw);
        }
        const r = el.querySelector('#res');
        if (hit) { r.innerHTML = `<span class="good">Logged in as ${W.esc(hit.n)}.</span>` + (hit.n === 'admin' && !par && pw !== hit.p ? '\n' + flag : ''); if (hit.n === 'admin' && !par && pw !== hit.p) { /* flag shown */ } }
        else r.innerHTML = '<span class="bad">Invalid credentials.</span>';
      };
      W.flagBox(el, flag, solve);
    },
  },
});
