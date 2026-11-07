registerLesson({
  id: 'recon', track: 'foundations', order: 2, level: 'Beginner', minutes: 40, prereq: 'networking',
  title: 'Reconnaissance & Scanning',
  summary: 'Map the attack surface: DNS, certificates, port scanning with nmap, service fingerprinting.',
  sections: [
    { h: 'Passive vs active recon', html: `
      <p><b>Passive</b> recon never touches the target: search engines, certificate transparency logs (crt.sh), WHOIS, DNS history, GitHub for leaked keys, job posts that reveal the stack, Shodan/Censys. <b>Active</b> recon sends packets to the target and shows up in logs.</p>
<pre><code>whois example.com
dig +short NS example.com
dig example.com ANY +noall +answer
dig axfr @ns1.example.com example.com      # zone transfer: almost always refused, always worth one try
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
subfinder -d example.com -silent           # aggregates passive sources</code></pre>
      <p>Why subdomains matter: <code>staging.</code>, <code>jenkins.</code>, <code>old-api.</code> are routinely less hardened than <code>www.</code>.</p>` },
    { h: 'Port scanning with nmap', html: `
      <p>You know TCP: SYN, SYN-ACK, ACK. A <b>SYN scan</b> (<code>-sS</code>) sends SYN and reads the reply: SYN-ACK = open, RST = closed, nothing/ICMP unreachable = filtered. It never completes the handshake, hence "half-open". It needs raw sockets (root).</p>
<pre><code>nmap -sn 192.168.56.0/24                 # host discovery only
nmap -sS -p- --min-rate 2000 -oA full 192.168.56.101      # all 65535 ports, fast
nmap -sC -sV -p 22,80,445 -oA detail 192.168.56.101       # default scripts + version detection
nmap -sU --top-ports 50 192.168.56.101                    # UDP: slow, often forgotten (SNMP, DNS, TFTP)
nmap --script vuln 192.168.56.101                         # NSE vuln checks: noisy, verify manually</code></pre>
      <table><tr><th>Flag</th><th>Meaning</th></tr>
      <tr><td><code>-Pn</code></td><td>skip host discovery (host blocks ping)</td></tr>
      <tr><td><code>-sV</code></td><td>probe banners, match against fingerprints</td></tr>
      <tr><td><code>-O</code></td><td>OS guess via TCP/IP stack quirks</td></tr>
      <tr><td><code>-T0..5</code></td><td>timing; lower is quieter, slower</td></tr>
      <tr><td><code>-oA</code></td><td>save all output formats. Always do this.</td></tr></table>
      <p>Faster workflow: <code>rustscan</code>/<code>masscan</code> to find ports, nmap to fingerprint only those.</p>` },
    { h: 'From ports to hypotheses', html: `
      <p>A scan is not the result, the <em>reasoning</em> is. For each open port ask: what software and version? known CVEs? default creds? auth required? which protocol weaknesses?</p>
      <table><tr><th>Port</th><th>Service</th><th>First questions</th></tr>
      <tr><td>21</td><td>FTP</td><td>anonymous login? cleartext creds?</td></tr>
      <tr><td>22</td><td>SSH</td><td>version, password auth enabled, reused keys</td></tr>
      <tr><td>80/443/8080</td><td>HTTP(S)</td><td>content discovery, tech stack, TLS config</td></tr>
      <tr><td>139/445</td><td>SMB</td><td>null sessions, signing, shares, outdated Samba/Windows</td></tr>
      <tr><td>2049</td><td>NFS</td><td>exports readable? <code>showmount -e</code></td></tr>
      <tr><td>3306/5432</td><td>MySQL/Postgres</td><td>should it face the network at all?</td></tr>
      <tr><td>6379</td><td>Redis</td><td>unauthenticated access is common</td></tr></table>
      <p>Web content discovery is the other half of recon:</p>
<pre><code>ffuf -u http://target/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc all -fc 404
ffuf -u http://target/ -H 'Host: FUZZ.target.htb' -w subdomains.txt -fs 1234   # vhost fuzzing</code></pre>
      <div class="callout warn"><b class="t">Detection</b><p>From the blue side, a SYN scan shows up as one source touching many ports with few completed handshakes. Rate-limit, alert on port-sweep patterns, and expose less. The best defense against recon is a short list of open ports.</p></div>` },
  ],
  quiz: [
    { q: 'nmap receives a RST in reply to a SYN on port 8443. The port is:', options: ['Open', 'Closed', 'Filtered', 'Running UDP'], answer: 1, why: 'RST means the host is reachable and nothing listens. Filtered means silence or an ICMP error from a firewall.' },
    { q: 'Why scan UDP separately?', options: ['nmap cannot do both at once', 'UDP services (DNS, SNMP, TFTP) are missed by TCP scans and often weakly secured', 'UDP is faster', 'It is required by law'], answer: 1, why: 'Different protocol, different attack surface. UDP scans are slow, so scope them with --top-ports.' },
    { q: 'Which is passive recon?', options: ['nmap -sS', 'ffuf directory brute force', 'Querying certificate transparency logs', 'Banner grabbing with nc'], answer: 2, why: 'CT logs are public data; you never contact the target.' },
  ],
  challenge: {
    title: 'Read the scan',
    brief: `<p>You scanned a box with <code>nmap -sC -sV -p-</code>. The output is below. One service banner contains a leaked note. Submit the flag.</p>`,
    hint: 'Scripts (-sC) print HTTP titles, robots.txt and headers. Decode what looks like base64.',
    mount(el, solve) {
      const flag = 'FLAG{banners_leak_everything}';
      el.insertAdjacentHTML('beforeend', `<pre><code>PORT     STATE SERVICE VERSION
21/tcp   open  ftp     vsftpd 2.3.4
22/tcp   open  ssh     OpenSSH 7.2p2 Ubuntu 4ubuntu2.10
| ssh-hostkey: 2048 aa:bb:cc:dd:ee:ff:00:11 (RSA)
80/tcp   open  http    Apache httpd 2.4.18 ((Ubuntu))
|_http-title: Acme Intranet
| http-headers:
|   Server: Apache/2.4.18 (Ubuntu)
|   X-Debug-Note: ${btoa('ops note: ' + flag)}
|_  Connection: close
3306/tcp open  mysql   MySQL 5.7.33 (access denied from your host)</code></pre>`);
      W.flagBox(el, flag, solve);
    },
  },
});
