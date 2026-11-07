registerLesson({
  id: 'crypto', track: 'crypto', order: 8, level: 'Intermediate', minutes: 55,
  title: 'Cryptography Misuse & Password Storage',
  summary: 'Encoding vs hashing vs encryption, how stored passwords get cracked, and the crypto mistakes found in real code.',
  sections: [
    { h: 'Vocabulary that matters', html: `
      <table><tr><th>Thing</th><th>Reversible?</th><th>Needs key?</th><th>Purpose</th></tr>
      <tr><td>Encoding (base64, hex, URL)</td><td>yes</td><td>no</td><td>Representation. <b>Not security.</b></td></tr>
      <tr><td>Hash (SHA-256)</td><td>no</td><td>no</td><td>Integrity, fingerprints</td></tr>
      <tr><td>MAC / HMAC</td><td>no</td><td>yes</td><td>Integrity + authenticity</td></tr>
      <tr><td>Symmetric (AES-GCM, ChaCha20-Poly1305)</td><td>yes</td><td>shared key</td><td>Confidentiality (+auth with AEAD)</td></tr>
      <tr><td>Asymmetric (RSA, ECDH, Ed25519)</td><td>yes/sign</td><td>key pair</td><td>Key exchange, signatures</td></tr>
      <tr><td>KDF (Argon2id, scrypt, bcrypt, PBKDF2)</td><td>no</td><td>no</td><td>Password storage: deliberately slow</td></tr></table>
      <p>Rule: <b>never invent your own</b>; use a vetted library (libsodium, <code>cryptography</code>, .NET <code>AesGcm</code>) and high-level APIs.</p>` },
    { h: 'Password cracking', html: `
      <p>Attackers with a leaked table crack hashes offline at GPU speed. Fast hashes (MD5, SHA-1, plain SHA-256) fall to billions of guesses per second; the defense is a <b>slow, salted, memory-hard KDF</b>.</p>
<pre><code>hashid 5f4dcc3b5aa765d61d8327deb882cf99          # identify type (MD5 here)
hashcat -m 0 hashes.txt rockyou.txt             # straight wordlist
hashcat -m 0 hashes.txt rockyou.txt -r rules/best64.rule   # mutations: P@ssw0rd!
hashcat -m 0 -a 3 hash.txt '?u?l?l?l?l?d?d'     # mask: Abcde12
john --wordlist=rockyou.txt --format=raw-md5 hashes.txt</code></pre>
      <p>Modes to recognize: <code>0</code> MD5, <code>100</code> SHA-1, <code>1400</code> SHA-256, <code>1800</code> sha512crypt (<code>$6$</code>), <code>3200</code> bcrypt (<code>$2*$</code>), <code>1000</code> NTLM, <code>13100</code> Kerberoast TGS, <code>16500</code> JWT HS256.</p>
<pre><code># what you should write
from argon2 import PasswordHasher
ph = PasswordHasher()          # Argon2id, random salt built in
stored = ph.hash(password)
ph.verify(stored, attempt)     # raises on mismatch</code></pre>
      <p>Salts defeat rainbow tables and make each hash an independent job; <b>pepper</b> (a secret kept outside the DB) adds protection if only the DB leaks.</p>` },
    { h: 'Mistakes found in real code', html: `
      <ul><li><b>ECB mode</b>: identical plaintext blocks give identical ciphertext blocks (the "ECB penguin"), and blocks can be cut and pasted. Use AEAD (GCM).</li>
      <li><b>Nonce reuse</b> in GCM/CTR/ChaCha: leaks XOR of plaintexts and, for GCM, the authentication key. Nonces must never repeat per key.</li>
      <li><b>Unauthenticated CBC</b> → padding oracle: if the server reveals whether padding was valid, an attacker decrypts without the key. Always authenticate (encrypt-then-MAC or AEAD).</li>
      <li><b>XOR with a repeating key</b> is breakable by frequency analysis. Single-byte XOR is trivial.</li>
      <li><b>Non-constant-time compare</b> on MACs leaks bytes by timing: use <code>hmac.compare_digest</code>.</li>
      <li><b>Hardcoded keys</b> and keys in the repo: scan with <code>gitleaks</code>/<code>trufflehog</code>. Rotate anything ever committed.</li>
      <li><b>Weak randomness</b>: <code>random</code>/<code>Math.random</code>/<code>System.Random</code> for tokens. Use <code>secrets</code>/<code>os.urandom</code>/<code>RandomNumberGenerator</code>.</li>
      <li><b>TLS</b>: check with <code>testssl.sh</code> or <code>sslscan</code>; disable old protocols and weak suites, verify certificates in clients (never <code>verify=False</code>).</li></ul>` },
  ],
  quiz: [
    { q: 'Base64-encoding a password before storing it is:', options: ['Secure enough', 'Reversible by anyone, so it is not protection', 'Equivalent to hashing', 'Better than MD5'], answer: 1, why: 'Encoding has no key and no secrecy.' },
    { q: 'Why is bcrypt/Argon2id preferred over SHA-256 for passwords?', options: ['Shorter output', 'Deliberately expensive and salted, drastically slowing offline guessing', 'Reversible', 'Standardized by TLS'], answer: 1, why: 'Password strength is low-entropy; cost factors are the only way to buy time.' },
    { q: 'AES-GCM with a repeated nonce under the same key:', options: ['Is fine', 'Breaks confidentiality and integrity guarantees', 'Only slows things', 'Is detected automatically'], answer: 1, why: 'Keystream reuse leaks plaintext XORs and exposes the GHASH key allowing forgeries.' },
  ],
  challenge: {
    title: 'Peel the layers',
    brief: `<p>A developer "encrypted" a secret like so: XOR every byte with a single-byte key, hex-encode, then base64-encode. The result is below. Recover the plaintext flag (the key is a single byte; brute-force all 256 and look for <code>FLAG{</code>).</p>`,
    hint: 'base64 decode → hex decode → for k in range(256): bytes(b ^ k for b in data). Python in your terminal is the intended tool.',
    mount(el, solve) {
      const flag = 'FLAG{xor_is_not_encryption}', key = 0x5a;
      const hex = [...flag].map(c => (c.charCodeAt(0) ^ key).toString(16).padStart(2, '0')).join('');
      el.insertAdjacentHTML('beforeend', `<div class="out">${btoa(hex)}</div>
<pre><code>import base64
d = bytes.fromhex(base64.b64decode("...").decode())
for k in range(256):
    t = bytes(b ^ k for b in d)
    if t.startswith(b"FLAG{"): print(k, t)</code></pre>`);
      W.flagBox(el, flag, solve);
    },
  },
});
