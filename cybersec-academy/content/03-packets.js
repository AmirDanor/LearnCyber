registerLesson({
  id: 'packets', track: 'foundations', order: 3, level: 'Beginner', minutes: 40, prereq: 'recon',
  title: 'Packet Analysis & Network Attacks',
  summary: 'Wireshark/tshark/tcpdump, display filters, why cleartext protocols lose, and classic L2/L3 attacks.',
  sections: [
    { h: 'Capturing and filtering', html: `
      <p>Capture filters (BPF) decide what is recorded; display filters (Wireshark) decide what is shown. Mixing the syntaxes up is the classic beginner error.</p>
<pre><code>sudo tcpdump -i eth0 -w cap.pcap 'host 10.0.0.5 and (port 21 or port 80)'
tshark -r cap.pcap -Y 'http.request.method == "POST"' -T fields -e ip.src -e http.host -e http.file_data
tshark -r cap.pcap -q -z follow,tcp,ascii,0        # follow stream 0
tshark -r cap.pcap -Y 'ftp.request.command == "PASS"' -T fields -e ftp.request.arg</code></pre>
      <p>Useful display filters: <code>tcp.flags.syn==1 &amp;&amp; tcp.flags.ack==0</code> (scans), <code>dns.qry.name contains "evil"</code>, <code>tls.handshake.type==1</code> (ClientHello, SNI shows the destination even under TLS), <code>http.cookie</code>, <code>kerberos</code>, <code>smb2</code>.</p>
      <p>Decrypting your own TLS: set <code>SSLKEYLOGFILE=~/keys.log</code> before launching a browser, then point Wireshark's TLS preferences at it. This is how you analyze your own app traffic without a MITM proxy.</p>` },
    { h: 'Why cleartext protocols lose', html: `
      <p>FTP, Telnet, HTTP basic auth, POP3/IMAP without TLS, SNMPv1/2c, and LDAP simple bind over the wire put credentials in the payload. Anyone on-path (shared Wi-Fi, a compromised switch port, a tap) reads them. Fix: TLS everywhere, SSH instead of Telnet/FTP, SNMPv3, LDAPS/StartTLS.</p>
      <h3>Layer 2 and 3 attacks (know them, know the mitigations)</h3>
      <table><tr><th>Attack</th><th>Mechanism</th><th>Mitigation</th></tr>
      <tr><td>ARP spoofing</td><td>Unsolicited ARP replies poison caches so the victim sends traffic to the attacker (on-path)</td><td>Dynamic ARP Inspection, static entries for gateways, 802.1X, encrypt end to end</td></tr>
      <tr><td>MAC flooding</td><td>Fill the switch CAM table so it floods frames like a hub</td><td>Port security</td></tr>
      <tr><td>VLAN hopping</td><td>Switch spoofing / double tagging</td><td>Disable DTP, no native VLAN on trunks</td></tr>
      <tr><td>Rogue DHCP / DNS spoof</td><td>Hand out attacker gateway or resolver</td><td>DHCP snooping, DNSSEC/DoT, HSTS</td></tr>
      <tr><td>LLMNR/NBT-NS poisoning</td><td>Windows falls back to broadcast name resolution; attacker answers and captures NTLM hashes (Responder)</td><td>Disable LLMNR/NBT-NS, require SMB signing</td></tr></table>
      <div class="callout legal"><b class="t">Lab only</b><p>On-path tooling (arpspoof, bettercap, Responder) on a network you do not control is illegal and affects real users. Practice in an isolated virtual network with your own VMs.</p></div>` },
    { h: 'Reading traffic like an analyst', html: `
      <p>Work top-down: <b>Statistics → Conversations / Protocol Hierarchy</b> to find who talks to whom and over what, then pivot to a stream. Anomalies to look for: beacons at regular intervals (C2), large outbound flows (exfiltration), DNS with long random labels (tunneling), plaintext credentials, unexpected protocols on odd ports.</p>
<pre><code># top talkers fast
tshark -r cap.pcap -q -z conv,tcp | head -20
# DNS names queried, counted
tshark -r cap.pcap -Y dns.flags.response==0 -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head</code></pre>` },
  ],
  quiz: [
    { q: 'Which is a Wireshark DISPLAY filter, not a BPF capture filter?', options: ['host 10.0.0.5', 'port 80', 'http.request.method == "POST"', 'tcp and src net 10.0.0.0/8'], answer: 2, why: 'Dotted field names with == are display filter syntax. BPF is what tcpdump/-f capture uses.' },
    { q: 'Even with TLS 1.3, an on-path observer can usually still learn:', options: ['The page URL path', 'POST bodies', 'The server name via SNI (unless ECH is used) and traffic volume/timing', 'Cookies'], answer: 2, why: 'SNI is in the ClientHello in the clear unless Encrypted Client Hello is used. Paths, bodies and cookies are encrypted.' },
    { q: 'Best mitigation against ARP spoofing on a managed switch:', options: ['Longer passwords', 'Dynamic ARP Inspection', 'Disable IPv6', 'Block port 80'], answer: 1, why: 'DAI validates ARP replies against the DHCP snooping binding table.' },
  ],
  challenge: {
    title: 'Credentials on the wire',
    brief: `<p>An analyst exported this stream from a capture of an internal server. Find the account password used to log in over the insecure protocol. Flag format: <code>FLAG{password}</code>.</p>`,
    hint: 'Look at the FTP command channel: USER then PASS.',
    mount(el, solve) {
      el.insertAdjacentHTML('beforeend', `<pre><code>10.0.0.5:49812 -> 10.0.0.9:21   [stream 4]
220 (vsFTPd 3.0.3)
USER deploy
331 Please specify the password.
PASS Sup3rS3cret-ci!
230 Login successful.
SYST
215 UNIX Type: L8
PASV
227 Entering Passive Mode (10,0,0,9,195,80).
RETR backup.tar.gz
226 Transfer complete.
QUIT</code></pre>`);
      W.flagBox(el, 'FLAG{Sup3rS3cret-ci!}', solve);
    },
  },
});
