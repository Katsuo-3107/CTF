# CTF Writeups

Writeups, solve scripts and notes from CTFs I play, focused on **Crypto** and **Reverse Engineering**, and expanding into **Web**.
The Highlights below are written in English with full reasoning and runnable scripts; other folders are raw notes and may be in Vietnamese or script-only.

[![CTFtime](https://img.shields.io/badge/CTFtime-profile-FF454B?style=flat-square)](https://ctftime.org/user/259931)

---

## ⭐ Highlights

| Event | Challenge | Category | Key idea |
|---|---|---|---|
| **LYKN CTF 2026** (63/658) | [21](./LYKN%20CTF%202026/Crypto/21) | Crypto | Recover an LCG from leaked states: eliminate `c`, then `a`, then find modulus `m` |
| | [Shortcut](./LYKN%20CTF%202026/Crypto/Shortcut) | Crypto | RSA leaking residues of `p-1` and `q-1` → recover the key |
| | [Whispering](./LYKN%20CTF%202026/Crypto/Whispering) | Crypto | NTRU-like lattice cryptosystem + side-channel leaking coefficient sums |
| **OmniCTF 2026 Quals** (269/778) | [Scp](./OmniCTF%202026%20Quals/Web/Scp) | Web | HTTP/2 downgrade request smuggling (H2.TE) + Jinja2 SSTI |
| | [dual_linera](./OmniCTF%202026%20Quals/Crypto/dual_linera) | Crypto | Two-modulus LWE with shared error → Hidden Number Problem, solved with LLL (SageMath) |
| | [orbital-strike-cannon](./OmniCTF%202026%20Quals/Crypto/orbital-strike-cannon) | Crypto | Leaked LCG + octonion state linearization, Gaussian elimination over F_p |
| **V1T CTF 2026** (140/952) | [Hextrap](./V1T%20CTF%202026/Crypto/Hextrap) | Crypto | RSA with smooth-order elliptic curves → Lenstra's ECM |
| **Kali Team CTF 2026** (153/645) | [Whispering Feather](./Kali%20Team%20CTF%202026/Reverse/Whispering%20Feather) | Reverse | aarch64 binary: dynamic debugging with QEMU + gdb-multiarch, key read from the stack |
| **BDSec CTF 2026** (336/545) | [borrowed memory](./BDSec%20CTF%202026/Reverse/borrowed%20memory) | Reverse | PRNG-built memory pool, hidden linked list, per-node checksums |

---

## Results

| Event | Rank | Top | Writeups |
|---|---|---|---|
| LYKN CTF 2026 | 63 / 658 | ~10% | [LYKN CTF 2026](./LYKN%20CTF%202026) |
| V1T CTF 2026 | 140 / 952 | ~15% | [V1T CTF 2026](./V1T%20CTF%202026) |
| Junior.Crypt.2026 CTF | 122 / 557 | ~22% | *(not published yet)* |
| Kali Team CTF 2026 | 153 / 645 | ~24% | [Kali Team CTF 2026](./Kali%20Team%20CTF%202026) |
| OmniCTF 2026 Quals | 269 / 778 | ~35% | [OmniCTF 2026 Quals](./OmniCTF%202026%20Quals) |
| Bush Bash CTF 2026 | 257 / 540 | ~48% | [Bush Bash CTF 2026](./Bush%20Bash%20CTF%202026) |
| BKISC CTF 2026 | 145 / 243 | ~60% | [BKISC CTF 2026](./BKISC%20CTF%202026) |
| BDSec CTF 2026 | 336 / 545 | ~62% | [BDSec CTF 2026](./BDSec%20CTF%202026) |

---

## By category

- **Crypto:** LYKN (21, Shortcut, Whispering) · OmniCTF (dual_linera, orbital-strike-cannon) · V1T (Hextrap, China 202) · BKISC (Kindergarten, lcg-in-lcg, matrix) · Bush Bash (xored, Beat Around The Bush)
- **Reverse:** Kali Team (Whispering Feather) · BDSec (borrowed memory, easy_RE) · Bush Bash (Hack The Vault I, password) · LYKN (fuoverflow)
- **Web:** OmniCTF (Scp)
- **Forensics:** LYKN (Follow The Layer, Remedy, Worldcup 1 & 2) · V1T (BasicsQnA)
- **Misc / OSINT:** OmniCTF (Baccarat) · BKISC (Collection) · V1T (OSINT)

---

## Notes

- Flags appear only for competitions that have **ended**; instance hosts and IPs have been removed.
- Challenge files belong to the organizers and are kept only so solutions can be reproduced. Large binaries are omitted; get originals from the event page.
- Each writeup follows the same shape: *tools → flag → analysis → solver → result → takeaways*.
