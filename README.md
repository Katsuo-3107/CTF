# CTF Writeups

Lời giải, script và ghi chú từ các giải CTF mình tham gia, tập trung vào **Crypto**, **Reverse** và đang mở rộng sang **Web**.
Mỗi bài có phần phân tích và script chạy được; bài dễ hoặc chưa kịp viết thì mình chỉ để script hoặc bỏ qua.

[![CTFtime](https://img.shields.io/badge/CTFtime-profile-FF454B?style=flat-square)](https://ctftime.org/user/259931)

---

## ⭐ Highlights

| Giải | Bài | Mảng | Ý chính |
|---|---|---|---|
| **LYKN CTF 2026** (63/658) | [21](./LYKN%20CTF%202026/Crypto/21) | Crypto | Khôi phục LCG khi lộ trạng thái: lần lượt triệt `c`, `a`, tìm modulus `m` |
| | [Shortcut](./LYKN%20CTF%202026/Crypto/Shortcut) | Crypto | RSA rò rỉ thông tin về `p-1`, `q-1` → khôi phục khóa |
| | [Whispering](./LYKN%20CTF%202026/Crypto/Whispering) | Crypto | Hệ mã kiểu NTRU + side-channel rò rỉ tổng hệ số |
| **OmniCTF 2026 Quals** (269/778) | [Scp](./OmniCTF%202026%20Quals/Web/Scp) | Web | HTTP/2 downgrade request smuggling (H2.TE) + SSTI |
| | [dual_linera](./OmniCTF%202026%20Quals/Crypto/dual_linera) | Crypto | LWE hai modulus → dựng lattice, giải bằng LLL (SageMath) |
| | [orbital-strike-cannon](./OmniCTF%202026%20Quals/Crypto/orbital-strike-cannon) | Crypto | Khôi phục LCG, tuyến tính hóa trạng thái, giải hệ phương trình |
| **V1T CTF 2026** (140/952) | [Hextrap](./V1T%20CTF%202026/Crypto/Hextrap) | Crypto | RSA mà bậc đường cong elliptic trơn → phân tích bằng ECM của Lenstra |
| **Kali Team CTF 2026** (153/645) | [Whispering Feather](./Kali%20Team%20CTF%202026/Reverse/Whispering%20Feather) | Reverse | Binary aarch64: debug động bằng QEMU + gdb-multiarch, lấy key từ stack |
| **BDSec CTF 2026** (336/545) | [borrowed memory](./BDSec%20CTF%202026/Reverse/borrowed%20memory) | Reverse | PRNG, danh sách liên kết trong memory pool, checksum |

---

## Kết quả các giải

| Giải | Hạng | Top | Writeup |
|---|---|---|---|
| LYKN CTF 2026 | 63 / 658 | ~10% | [LYKN CTF 2026](./LYKN%20CTF%202026) |
| V1T CTF 2026 | 140 / 952 | ~15% | [V1T CTF 2026](./V1T%20CTF%202026) |
| Junior.Crypt.2026 CTF | 122 / 557 | ~22% | *(chưa đăng)* |
| Kali Team CTF 2026 | 153 / 645 | ~24% | [Kali Team CTF 2026](./Kali%20Team%20CTF%202026) |
| OmniCTF 2026 Quals | 269 / 778 | ~35% | [OmniCTF 2026 Quals](./OmniCTF%202026%20Quals) |
| Bush Bash CTF 2026 | 257 / 540 | ~48% | [Bush Bash CTF 2026](./Bush%20Bash%20CTF%202026) |
| BKISC CTF 2026 | 145 / 243 | ~60% | [BKISC CTF 2026](./BKISC%20CTF%202026) |
| BDSec CTF 2026 | 336 / 545 | ~62% | [BDSec CTF 2026](./BDSec%20CTF%202026) |

---

## Theo mảng

- **Crypto:** LYKN (21, Shortcut, Whispering) · OmniCTF (dual_linera, orbital-strike-cannon) · V1T (Hextrap, China 202) · BKISC (Kindergarten, lcg-in-lcg, matrix) · Bush Bash (xored, Beat Around The Bush)
- **Reverse:** Kali Team (Whispering Feather) · BDSec (borrowed memory, easy_RE) · Bush Bash (Hack The Vault I, password, ⟨⟩⟨⟩) · LYKN (fuoverflow)
- **Web:** OmniCTF (Scp)
- **Forensics:** LYKN (Follow The Layer, Remedy, Worldcup 1 & 2) · V1T (BasicsQnA)
- **Misc / OSINT:** OmniCTF (Baccarat) · BKISC (Collection) · V1T (OSINT)

---

## Ghi chú

- Flag chỉ xuất hiện trong writeup của các giải **đã kết thúc**.
- File đề (binary, source) thuộc về ban tổ chức, mình giữ lại chỉ để tái hiện lời giải. File nặng (như `.exe`) được bỏ ra; xin file gốc từ trang giải nếu cần.
- Cấu trúc mỗi bài: *Tool → Flag → phân tích → script → kết quả*.
