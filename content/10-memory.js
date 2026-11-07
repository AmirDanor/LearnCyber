registerLesson({
  id: 'memory', track: 'systems', order: 10, level: 'Advanced', minutes: 70, prereq: 'C, asm',
  title: 'Memory Corruption & Reverse Engineering',
  summary: 'Why unchecked copies corrupt the stack, how mitigations (canary, NX, ASLR, PIE) change the game, and the RE toolchain.',
  sections: [
    { h: 'The stack frame and the bug', html: `
      <p>You know basic C and asm, so this is the intersection. On x86-64, a function call pushes the <b>return address</b>, then the callee saves the old frame pointer and reserves space for locals. Locals grow toward lower addresses, but buffers are written toward <b>higher</b> addresses, toward the saved frame pointer and return address.</p>
<pre><code>#include &lt;stdio.h&gt;
#include &lt;string.h&gt;
void greet(const char *in) {
    char name[16];
    strcpy(name, in);        // BUG: no bounds check
    printf("hi %s\\n", name);
}</code></pre>
<pre><code>higher addr   | return address (8)   |  ← control flow decided by this
              | saved RBP (8)        |
              | name[16]             |  ← strcpy writes upward from here
lower addr    |                      |</code></pre>
      <p>Input longer than 16 bytes overflows into saved RBP, and at 24+ bytes into the return address. Whoever controls those bytes controls where <code>ret</code> goes. That is the whole principle; weaponizing it against modern defenses is what takes skill, and the defenses are exactly what you should know.</p>
      <h3>Bug classes beyond stack overflow</h3>
      <p>Heap overflow, use-after-free, double free, integer overflow leading to a short allocation, format-string bugs (<code>printf(user)</code> reads/writes memory), off-by-one, type confusion, uninitialized memory. Memory-safe languages (Rust, C#, Go) remove most of these, which is why the industry is migrating.</p>` },
    { h: 'Mitigations', html: `
      <table><tr><th>Defense</th><th>What it does</th><th>Check / note</th></tr>
      <tr><td>Stack canary</td><td>Random value between locals and return address, verified before <code>ret</code>; overflow aborts</td><td><code>-fstack-protector-strong</code>; leaks defeat it</td></tr>
      <tr><td>NX / DEP</td><td>Data pages are not executable</td><td>Pushes attackers to code-reuse (ROP)</td></tr>
      <tr><td>ASLR + PIE</td><td>Randomize stack/heap/libs/binary base</td><td>Need an info leak to learn addresses</td></tr>
      <tr><td>RELRO</td><td>Protects GOT from overwrite</td><td>Full RELRO = read-only GOT</td></tr>
      <tr><td>CFI / shadow stack</td><td>Constrain or duplicate return targets</td><td>Hardware-assisted on newer CPUs</td></tr>
      <tr><td>Fortify, sanitizers</td><td>Compile-time/runtime checks</td><td>ASan in CI + fuzzing</td></tr></table>
<pre><code>checksec --file=./vuln           # canary / NX / PIE / RELRO summary (pwntools)
gcc -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now -o safe safe.c</code></pre>` },
    { h: 'The RE and debugging toolchain', html: `
      <table><tr><th>Tool</th><th>Use</th></tr>
      <tr><td><code>file</code>, <code>strings</code>, <code>readelf</code>, <code>objdump -d</code></td><td>Triage a binary in 30 seconds</td></tr>
      <tr><td><b>Ghidra</b> (free) / IDA / Binary Ninja</td><td>Disassembly and decompiler: rename variables, follow xrefs, recover logic</td></tr>
      <tr><td><b>gdb</b> + pwndbg/GEF</td><td>Dynamic analysis: breakpoints, stack view, <code>x/20gx $rsp</code></td></tr>
      <tr><td><code>strace</code> / <code>ltrace</code></td><td>Syscalls and library calls: where does it open files or compare passwords?</td></tr>
      <tr><td>pwntools (Python)</td><td>Drive processes, find offsets via cyclic patterns, script analysis</td></tr>
      <tr><td>AFL++ / libFuzzer</td><td>Coverage-guided fuzzing: how many real memory bugs are found</td></tr></table>
<pre><code>gdb -q ./vuln
(gdb) break greet
(gdb) run $(python3 -c 'print("A"*40)')
(gdb) x/12gx $rsp          # inspect the frame
(gdb) info frame           # where is saved rip?
python3 -c 'from pwn import *; print(cyclic(64))'   # unique pattern; the crashing value tells the offset</code></pre>
      <p>Practice path: crackmes and reversing challenges first, then pwn.college (excellent, free, structured), then ROP Emporium, then real CVE write-ups. Always on your own VMs/CTF infrastructure.</p>` },
  ],
  quiz: [
    { q: 'A stack canary mainly protects against:', options: ['Format strings', 'Linear stack buffer overflows overwriting the return address', 'Use-after-free', 'SQL injection'], answer: 1, why: 'The check fails before ret, aborting the process. It does not cover other bug classes or leaks.' },
    { q: 'ASLR alone does NOT help if:', options: ['The binary is compiled with PIE', 'The attacker obtains an address leak', 'NX is on', 'The stack is non-executable'], answer: 1, why: 'A leaked pointer reveals the randomized base, restoring knowledge of layout.' },
    { q: 'NX (non-executable stack) motivated which attacker technique?', options: ['SQLi', 'Code reuse such as ROP', 'ARP spoofing', 'Phishing'], answer: 1, why: 'If injected data cannot execute, reuse existing executable code snippets.' },
  ],
  challenge: {
    title: 'Where does the return address start?',
    brief: `<p>The function above has <code>char name[16]</code> and saves RBP (8 bytes) before the return address. Use the stack visualizer: choose an input length and watch which cells get overwritten. Submit the smallest length that corrupts the return address as <code>FLAG{N}</code> (N = the number). Toggle the canary to see how it changes the outcome.</p>`,
    hint: '16 buffer bytes + 8 bytes saved RBP = the 25th byte lands in the return address.',
    mount(el, solve) {
      el.insertAdjacentHTML('beforeend', `
        <div class="row"><label>input length: <b id="n">8</b></label><input type="range" id="len" min="0" max="40" value="8" style="flex:1"><label><input type="checkbox" id="can"> stack canary</label></div>
        <div class="stack" id="st"></div><div class="out" id="v"></div>`);
      const draw = () => {
        const n = +el.querySelector('#len').value, can = el.querySelector('#can').checked;
        el.querySelector('#n').textContent = n;
        const cells = [['name[0..15]', 0, 16], ...(can ? [['canary', 16, 24]] : []), ['saved RBP', can ? 24 : 16, can ? 32 : 24], ['return address', can ? 32 : 24, can ? 40 : 32]];
        const start = cells; // contiguous layout, offsets are byte positions from buffer start
        el.querySelector('#st').innerHTML = start.map(([nm, a, b]) => `<div class="cell ${n > a ? 'hit' : ''} ${nm === 'canary' ? 'canary' : ''}"><span>${nm}</span><span>bytes ${a}-${b - 1} ${n > a ? '(' + (Math.min(n, b) - a) + ' written)' : ''}</span></div>`).join('');
        const ret = start[start.length - 1][1];
        el.querySelector('#v').innerHTML = n <= ret
          ? (n > 16 && can ? '<span class="warnc">Canary overwritten: __stack_chk_fail aborts before ret. Process crashes, control flow safe.</span>' : '<span class="good">Return address intact.</span>')
          : (can ? '<span class="warnc">Return address overwritten, but the canary check aborts first (unless the attacker leaks/guesses it).</span>' : '<span class="bad">Return address corrupted: ret would jump to attacker-influenced data. Process most likely segfaults at that address.</span>');
      };
      el.querySelector('#len').oninput = draw; el.querySelector('#can').onchange = draw; draw();
      W.flagBox(el, 'FLAG{25}', solve);
    },
  },
});
