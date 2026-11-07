registerLesson({
  id: 'privesc', track: 'systems', order: 9, level: 'Advanced', minutes: 55, prereq: 'Linux, auth',
  title: 'Linux Privilege Escalation',
  summary: 'After a low-privilege foothold: systematic enumeration and the misconfigurations that hand you root.',
  sections: [
    { h: 'Enumeration is the skill', html: `
      <p>Privilege escalation is rarely a clever exploit; it is <b>careful enumeration</b> of misconfiguration. Work through a checklist:</p>
<pre><code>id; hostname; uname -a; cat /etc/os-release
sudo -l                                     # what may I run as root?
find / -perm -4000 -type f 2&gt;/dev/null      # SUID binaries
getcap -r / 2&gt;/dev/null                     # file capabilities
cat /etc/crontab; ls -la /etc/cron.*        # scheduled jobs and who can edit them
ps aux; ss -tlnp                            # processes, local-only services
find / -writable -type f 2&gt;/dev/null | grep -v -E '^/(proc|sys|dev)'
grep -rIl 'password' /var/www /opt /home 2&gt;/dev/null   # secrets in files
env; cat ~/.bash_history</code></pre>
      <p>Automate the first pass with <code>linpeas.sh</code> or <code>pspy</code> (watch processes without root, great for cron), then read the output with your brain.</p>` },
    { h: 'Common paths to root', html: `
      <table><tr><th>Misconfiguration</th><th>Why it is exploitable</th><th>Fix</th></tr>
      <tr><td><code>sudo</code> on an editor/pager/interpreter (vim, less, find, python)</td><td>These can spawn a shell; running them as root gives a root shell. See GTFOBins.</td><td>Sudo only exact, non-interactive commands; <code>NOEXEC</code></td></tr>
      <tr><td>SUID on unexpected binaries</td><td>Runs as owner (root) regardless of caller</td><td>Remove SUID, audit baseline</td></tr>
      <tr><td>Writable cron script / PATH hijack</td><td>Root executes a file you can modify, or finds your binary first</td><td>Root-owned scripts, absolute paths</td></tr>
      <tr><td>Wildcard in root cron (<code>tar *</code>)</td><td>Filenames become options</td><td>Use <code>--</code>, avoid wildcards</td></tr>
      <tr><td>Docker group membership</td><td>Mount host filesystem into a container = root</td><td>Treat docker group as root</td></tr>
      <tr><td>Passwords reused / in config files</td><td>Lateral/vertical via <code>su</code></td><td>Secret management, unique creds</td></tr>
      <tr><td>Kernel / userland CVE (e.g. Dirty Pipe, PwnKit)</td><td>Local exploit in old software</td><td>Patch</td></tr></table>
      <p>GTFOBins (gtfobins.github.io) lists how legitimate binaries are abused; LOLBAS is the Windows equivalent. As a devops engineer, notice how many of these are ordinary operational shortcuts: <em>"just give the CI user sudo"</em>.</p>
      <div class="callout warn"><b class="t">Defender view</b><p>Detect with auditd rules on <code>execve</code> of unusual SUID/sudo paths, file integrity monitoring on cron and sudoers, and alerts on new SUID files. Containers: drop capabilities, read-only rootfs, no docker.sock mounts.</p></div>` },
  ],
  quiz: [
    { q: 'Why is "sudo vim" with NOPASSWD effectively root?', options: ['vim runs faster', 'vim can execute shell commands, inheriting root', 'vim edits root files only', 'sudo disables logging'], answer: 1, why: 'Editors/pagers spawn subshells (:!sh). Root-owned process = root shell.' },
    { q: 'A root cron job runs /opt/backup.sh, which is writable by group "dev" (you are in it). You can:', options: ['Nothing', 'Insert commands that root will execute at the next run', 'Only read it', 'Delete cron'], answer: 1, why: 'Writable files executed by privileged contexts are code execution as that user.' },
    { q: 'Membership in the docker group is best treated as:', options: ['Harmless', 'Equivalent to root on the host', 'Read-only access', 'Network admin'], answer: 1, why: 'You can start a privileged container with the host root mounted.' },
  ],
  challenge: {
    title: 'Own the box',
    brief: `<p>You have a shell as <code>www-data</code> on a simulated host. Available commands: <code>id</code>, <code>sudo -l</code>, <code>find / -perm -4000</code>, <code>cat /etc/crontab</code>, <code>cat &lt;file&gt;</code>, <code>help</code>. Enumerate, find the route to root, then read <code>/root/flag.txt</code>.</p>`,
    hint: 'sudo -l shows a NOPASSWD entry. GTFOBins on vim: sudo vim -c ":!/bin/sh". In this sim type: sudo vim -c ":!/bin/sh"',
    mount(el, solve) {
      let root = false;
      const flag = 'FLAG{enumerate_then_escalate}';
      W.terminal(el, {
        banner: 'www-data@acme-web:/var/www$ — type help',
        prompt: 'www-data@acme-web:~$ ',
        handler(c, api) {
          if (c === 'help') return 'id | sudo -l | find / -perm -4000 | cat /etc/crontab | cat <file> | sudo <cmd>';
          if (c === 'id') return root ? 'uid=0(root) gid=0(root) groups=0(root)' : 'uid=33(www-data) gid=33(www-data) groups=33(www-data)';
          if (c === 'sudo -l') return 'User www-data may run the following commands on acme-web:\n    (root) NOPASSWD: /usr/bin/vim';
          if (c.startsWith('find / -perm -4000')) return '/usr/bin/passwd\n/usr/bin/sudo\n/usr/bin/mount\n/bin/su';
          if (c === 'cat /etc/crontab') return '17 * * * * root cd / && run-parts --report /etc/cron.hourly';
          if (/^sudo\s+vim\s+-c\s+['"]?:!\/bin\/(ba)?sh['"]?$/.test(c)) { root = true; api.prompt('root@acme-web:~# '); return 'Dropped into a root shell.'; }
          if (c === 'cat /root/flag.txt') return root ? flag : 'cat: /root/flag.txt: Permission denied';
          if (c.startsWith('cat ')) return 'cat: ' + c.slice(4) + ': No such file or directory';
          if (c === '') return;
          return c.split(' ')[0] + ': command not found (try help)';
        },
      });
      W.flagBox(el, flag, solve);
    },
  },
});
