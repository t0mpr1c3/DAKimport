### 1. How the Encryption Works

Only the **RLE-compressed payloads** inside the **color pattern block chain** and **stitch pattern block chain** are encrypted. Everything else in the .stp file—the 248-byte (0xF8) header, every 4-byte block header (end\_row and size), the color palette, stitch palette, colour changer table, notes, cables, stitch definitions, publication record, and trace image—is stored in **plaintext**.

The encrypted payloads use a **symmetric XOR stream cipher** with a **21,000-byte keystream** (key\[0..20999\]), derived directly from the file's plaintext header:

1. **Key material from the header (plaintext)**

   - current\_version (0x20, 1 byte)

   - Designer\_num (0x35, int32)

   - Pattern\_Number (0x39, int32)

   - Random\_num (0x3D, signed int16, randomized per file)

   - Designer\_flag\_options (0x3F, uint16)

   - Designers\_customer\_licence (0x41, Delphi ShortString)

   - Designer\_msg (0x60, Delphi ShortString)

2. **Stage 1 — Integer accumulator (k)**

   - An initial 32-bit signed integer k and two salt values (salt1, salt2) are computed from the numeric fields above.

   - A short byte string s is assembled by concatenating Designer\_msg, Designers\_customer\_licence, decimal Random\_num, and decimal current\_version with fixed truncation limits (in DK9: 6, 21, 36, 41, 56, 71 bytes).

   - A loop iterates 1-based over each byte of s, shifting it right by 1 and mixing it into k using three alternating integer formulas (i % 3).

3. **Stage 2 — Repeating ASCII digit table (t)**

   - A string t (up to 120 bytes) is formed by concatenating the decimal ASCII strings of 3k, k, 4k, 2k, 5k, 6k, 8k, and 7k (with progressive truncation caps every 15 bytes).

4. **Stage 3 — Expanding to 21,000 bytes & XORing blocks**

   - For i = 1..21000:  
key\[i - 1\] = ((k mod i) & 0xFF) ^ t\[i mod len(t)\]

   - Each pattern block restarts at key\[0\] and XORs byte-for-byte:  
plaintext\[j\] = ciphertext\[j\] ^ key\[j\]

### 2. Why this kind of Obfuscation?

- **Structurally, for 1990s/2000s proprietary desktop software:** Combining run-length encoding (RLE) with a homegrown arithmetic XOR stream tied to header metadata (license ID, designer number, random seed) is very typical of Delphi/Pascal/C++ desktop applications from that era trying to protect commercial pattern packs or prevent casual hex editing.

- **Cryptographically:** It is **not** a standard cipher (such as AES, RC4, ChaCha20, or DES). It is custom obfuscation ("homebrew" stream generation) with major cryptographic weaknesses:

  - **Keystream reuse ("many-time pad"):** Every block in both the color chain and stitch chain reuses key\[0..size-1\] from index 0. XORing any two blocks together cancels out the keystream completely.

  - **Predictable periodic structure:** t consists only of ASCII characters '0'..'9' and '-'. Unfortunately, once i \> |k|, k mod i equals the constant k, the tail of the keystream degrades into a short repeating cycle (at most len(t) ≤ 120 bytes) XORed with a single constant byte.

  - This makes it possible to deduce given a few example files

### 3. Encryption

**No secret keys are needed to decrypt .stp files.**

- **All per-file inputs are in the plaintext header:** Every seed, salt, licence string, and random number (RandomNum, DesignerNum, etc.) is stored unencrypted in the file itself so any copy of DesignaKnit can open the pattern without contacting a server or asking the user for a password.

- The protection relies entirely on **security through obscurity** rather than a secret cryptographic key.

