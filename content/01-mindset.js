registerLesson({
  id: 'mindset', track: 'foundations', order: 1, level: 'Start here', minutes: 25,
  title: 'Mindset, Methodology & Your Lab',
  summary: 'How attackers think, how engagements are structured, and the lab you will practice in.',
  sections: [
    { h: 'The attacker mindset', html: `
      <p>Security is the study of the gap between <b>how a system is supposed to behave</b> and <b>how it actually behaves under hostile input</b>. As a backend/devops engineer you already write the "supposed to". Offense is asking: <em>what assumption did the author make, and can I violate it?</em></p>
      <table><tr><th>Assumption</th><th>Violation</th><th>Bug class</th></tr>
      <tr><td>"This field is a name"</td><td>It is SQL / HTML / a shell string</td><td>Injection, XSS</td></tr>
      <tr><td>"Only our client calls this API"</td><td>Anyone can craft requests</td><td>Broken access control, IDOR</td></tr>
      <tr><td>"The length is at most 16"</td><td>It is 400</td><td>Memory corruption</td></tr>
      <tr><td>"Requests arrive one at a time"</td><td>Send 50 in parallel</td><td>Race conditions</td></tr>
      <tr><td>"The internal network is trusted"</td><td>One foothold inside</td><td>Lateral movement, SSRF</td></tr></table>
      <p>Defender frameworks you will see everywhere: the <b>CIA triad</b> (confidentiality, integrity, availability), <b>least privilege</b>, <b>defense in depth</b>, <b>fail closed</b>.</p>` },
    { h: 'Engagement methodology', html: `
      <p>Real work follows a repeatable loop. Whether it is a pentest, a bug bounty or a CTF:</p>
      <ol><li><b>Scope &amp; authorization</b>: what is in, what is out, when, how loud may you be.</li>
      <li><b>Recon</b> (passive then active): map the attack surface.</li>
      <li><b>Enumeration</b>: versions, endpoints, parameters, users, trust relationships.</li>
      <li><b>Vulnerability analysis</b>: hypothesize, then verify with the least invasive proof.</li>
      <li><b>Exploitation</b>: prove impact (read a flag, show a record), do not wreck things.</li>
      <li><b>Post-exploitation</b>: privilege escalation, pivoting, what data is reachable.</li>
      <li><b>Reporting</b>: reproducible steps, impact, severity, <em>fix</em>. The report is the product.</li></ol>
      <p>Mapping to MITRE ATT&amp;CK gives you a shared vocabulary: <i>Reconnaissance → Initial Access → Execution → Persistence → Privilege Escalation → Defense Evasion → Credential Access → Discovery → Lateral Movement → Collection → Exfiltration → Impact</i>. Learn the matrix at attack.mitre.org; defenders map detections onto it.</p>
      <div class="callout legal"><b class="t">Legal</b><p>Authorization is the line between a pentester and a criminal. Keep scope documents. In bug bounty, read the policy: out-of-scope assets, no DoS, no data access beyond proof.</p></div>` },
    { h: 'Build your lab', html: `
      <p>You are a devops person, so treat the lab as infrastructure-as-code. Recommended: host-only/NAT network, snapshots before every experiment.</p>
      <ul><li><b>Attacker VM</b>: Kali or Parrot (or a plain Debian with tools you install yourself, which teaches more).</li>
      <li><b>Targets</b>: Docker is the fastest way to get vulnerable apps.</li></ul>
<pre><code># intentionally vulnerable web apps, bound to localhost only
docker run -d --name juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop
docker run -d --name dvwa  -p 127.0.0.1:8080:80   vulnerables/web-dvwa
docker run -d --name webgoat -p 127.0.0.1:8081:8080 webgoat/webgoat</code></pre>
      <p>Bind to <code>127.0.0.1</code>: these apps are deliberately compromised, never expose them to a LAN or the internet. For OS-level practice, run VulnHub or Hack The Box machines. See <a href="#/resources">Labs &amp; resources</a>.</p>
      <div class="callout tip"><b class="t">Habit</b><p>Keep a notes tree (Obsidian/CherryTree): one file per target with commands run, output, and findings. Professionals live and die by their notes.</p></div>` },
  ],
  quiz: [
    { q: 'You find a forgotten test server owned by your client, but it is not listed in the scope document. You should:', options: ['Test it quickly since it is their asset', 'Ask for written scope confirmation first', 'Scan it passively only so nobody notices', 'Skip it silently'], answer: 1, why: 'Ownership by the client is not authorization to test that asset. Ask, get it in writing.' },
    { q: 'Which phase produces the deliverable the customer actually pays for?', options: ['Exploitation', 'Recon', 'Reporting', 'Persistence'], answer: 2, why: 'Impact, reproduction steps and remediation advice are the value.' },
    { q: 'Binding a vulnerable Docker app to 0.0.0.0 on a coffee-shop network is bad because:', options: ['It slows the app', 'Strangers can attack a deliberately vulnerable service on your machine', 'Docker forbids it', 'It breaks TLS'], answer: 1, why: 'These apps are designed to be exploitable. Bind to localhost or an isolated network.' },
  ],
});
