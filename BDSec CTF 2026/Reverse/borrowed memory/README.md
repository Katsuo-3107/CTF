# Borrowed Memory

**Event:** BDSec CTF 2026 · **Category:** Reverse Engineering · **Tools:** Detect It Easy, IDA Pro / Ghidra, Python 3

**Flag:** `BDSEC{p01nt3rs_l13_bUt_0ffs3ts_r3m3mb3r}`

---

## 1. File triage

I first ran **Detect It Easy (DIE)** on `borrowed_memory.bdsec` to learn its format, architecture and protections before reading any code.

* **Format:** ELF64
* **Architecture:** AMD64 (x86-64)
* **Type:** console application, dynamically linked
* **Target OS:** GNU/Linux 64-bit
* **Compiler:** GCC / Clang
* **Protections:** stack canary (`__readfsqword(0x28u)`), NX enabled, PIE
* **Packing:** none (no UPX or similar)

<img width="905" height="657" alt="image" src="https://github.com/user-attachments/assets/20fe204e-7f6d-41af-b001-79a661db56a2" />

### Notes

* 64-bit Linux, so arguments follow the System V AMD64 ABI (rdi, rsi, rdx, rcx, r8, r9).
* A stack canary protects the buffer `v55`.
* No packer, so the binary can go straight into **IDA Pro** or **Ghidra** for decompilation.

---

## 2. Running it

`./borrowed_memory.bdsec` prints an ASCII banner and waits for input:

```text
        _________________________________________
       /                                         \
      /          B D S e c   C T F   2 0 2 6      \
     /_____________________________________________\
     |                                             |
     |              BORROWED MEMORY                |
     |                                             |
     |        0x???? -> 0x???? -> 0x????           |
     |_____________________________________________|

Return what was borrowed.
> 
```

Any arbitrary string or number gets an immediate reply:

```text
rejected
```

### First impressions

* The banner `0x???? -> 0x???? -> 0x????` hints at a **linked list**, a chain of memory pointers.
* "Return what was borrowed" suggests we must return the exact sequence of addresses, in link order, that the program built.

---

## 3. Reversing the control flow

In **IDA Pro**, `main` decompiles into these stages.

### Stage 1: fill the PRNG buffer (`byte_555555558080`)

The program fills a 2048-byte (`0x800`) buffer with a PRNG seeded with `-1847521883`:

```c
v5 = -1847521883;
v4 = 0;
do
{
  v6 = (v5 + v4 + 73244475) ^ ((v5 + (_DWORD)v4 + 73244475) << 13);
  v5 = (32 * ((v6 >> 17) ^ v6)) ^ (v6 >> 17) ^ v6;
  byte_555555558080[v4++] = v5 >> 11;
}
while ( v4 != 2048 );
```

### Stage 2: plant hidden nodes in the memory pool

After the PRNG loop, the program overwrites specific offsets of `byte_555555558080` with `byte`, `word` and `dword` values:

```c
word_5555555580A0 = 32149;
word_555555558224 = 5879;
byte_555555558226 = 91;
...
```

IDA shows these as separate globals (`word_...`, `byte_...`), but they are really the fields of **nodes** of a linked list hidden inside the 2048-byte buffer.

### Stage 3: validating the input

A `do-while` loop reads values from the user:

```c
v16 = strtoul(v10, &endptr, 0);
...
if ( (_BYTE)v20 || v18 - 0x4000 > 0x7FF )
{
LABEL_8:
  puts("rejected");
  ...
}
*(_WORD *)v8 = v18;
v8 += 2;
```

This shows that:

1. Input is parsed with `strtoul` (hex `0x...` and decimal are both accepted).
2. The check `v18 - 0x4000 <= 0x7FF` forces every address into the virtual range **`0x4000` to `0x47FF`**.
3. Address mapping: `input_address = 0x4000 + offset (v25)`.

### Stage 4: walking the list and checking checksums

The first node's offset is

```text
v25 = word_5555555580A0 XOR 0x7C31 = 32149 XOR 0x7C31 = 0x01A4
```

At each node `v25` the program:

1. **Matches the address:** compares the user's address with `v25 + 0x4000`.
2. **Determines the node type (`v28`):** `v28 = byte[v25] XOR (v25 >> 3)`.
3. **Computes the next node (`v34`):**
   * **Type 0 (`0xC0`):** rotate (`__ROL2__`) and bitwise-NOT the data at offsets `v25+5`, `v25+6`.
   * **Type 1 (`0xC1`):** non-linear lookup into the PRNG array combined with a multiplication by `4919` and the constant `0xA55A`.
   * **Type 2 (`0xC2`):** XOR the data at offsets `v25+2`, `v25+3` with the state variable `v22`.
   * **Type 3 (`0xC3`):** add the state variable `v48` to the offset `v25`.
4. **Verifies a checksum (`v35`):** compared with the two signature bytes at `[v25 + 8]` and `[v25 + 9]`. A mismatch prints `rejected`.
5. **Updates the key state:** each step updates `v26`, `v23`, `v22`, `v48` and writes into the arrays `v52`, `v53`.

The loop runs exactly 12 times, until `v22 == 0xB223` and the next offset `v34 == 0xFFFF` (the NULL pointer).

### Stage 5: decrypting the flag

If all 12 addresses are correct, the program combines the entered addresses (`v50`), the accumulated key arrays (`v52`, `v53`) and the static array `byte_555555556220` to decrypt each flag character:

```c
do
{
  v45 = 7 * v44;
  v46 = (v52[v44 % 12] >> (8 * (v44 & 3))) ^ v53[(5 * v44 + 1) % 12] ^ (29 * v44) ^ byte_555555556220[v44];
  ++v44;
  putc(v50[2 * ((v45 + 3) % 12)] ^ v46, stdout);
}
while ( v44 != 40 );
```

---

## 4. Solving

I wrote a Python script that reproduces the whole initialization (PRNG buffer, byte patches) and the state-transition logic, so the 12 node addresses fall out automatically.

### Solver (`solve.py`)

```python
#!/usr/bin/env python3

def u32(x): 
    return x & 0xFFFFFFFF

def rol2(val, count):
    count %= 16
    val &= 0xFFFF
    return ((val << count) | (val >> (16 - count))) & 0xFFFF

# 1. Rebuild the 2048-byte PRNG buffer
BASE = 0x555555558080
v5 = -1847521883 & 0xFFFFFFFF
buf = bytearray(2048)

for v4 in range(2048):
    sum1 = u32(v5 + v4 + 73244475)
    v6 = u32(sum1 ^ u32(sum1 << 13))
    temp = u32(v6 >> 17) ^ v6
    v5 = u32(u32(32 * temp) ^ temp)
    buf[v4] = (v5 >> 11) & 0xFF

# Helpers that overwrite bytes/words/dwords in the buffer
def set_w(addr, val):
    off = addr - BASE
    buf[off] = val & 0xFF
    buf[off+1] = (val >> 8) & 0xFF

def set_b(addr, val):
    buf[addr - BASE] = val & 0xFF

def set_d(addr, val):
    off = addr - BASE
    for i in range(4):
        buf[off+i] = (val >> (8*i)) & 0xFF

# 2. Apply the same patches the decompiled C performs
set_w(0x5555555580A0, 32149)
set_w(0x555555558224, 5879)
set_w(0x55555555822B, -24901)
set_w(0x555555558372, -25156)
set_w(0x555555558377, 5199)
set_w(0x55555555810A, -14811)
set_w(0x5555555581CA, -11694)
set_w(0x55555555829D, -10880)
set_w(0x5555555582A4, -14203)
set_w(0x55555555852A, 27833)
set_w(0x55555555852F, -2850)
set_w(0x555555558116, 29532)
set_b(0x555555558226, 91)
set_b(0x55555555822D, 84)
set_b(0x555555558370, -100)
set_b(0x555555558379, -86)
set_b(0x5555555581C3, -23)
set_b(0x5555555581C7, 6)
set_b(0x5555555581CC, 9)
set_b(0x5555555583EC, -83)
set_d(0x5555555583F1, -1201983522)
set_b(0x5555555583F5, -118)
set_b(0x55555555829F, 92)
set_b(0x5555555582A6, 0x80)
set_b(0x555555558528, 87)
set_b(0x555555558531, 76)
set_b(0x555555558176, -33)
set_b(0x55555555817A, 61)
set_w(0x55555555817D, -23698)
set_b(0x55555555817F, 87)
set_b(0x5555555585DB, 107)
set_d(0x5555555585E0, 1157791348)
set_b(0x5555555585E4, -72)
set_w(0x555555558397, 6049)
set_w(0x55555555839E, -29950)
set_w(0x55555555870E, 3255)
set_w(0x555555558713, -20387)
set_w(0x55555555812E, 6363)
set_w(0x5555555582E1, -7732)
set_w(0x55555555813B, -26450)
set_w(0x555555558140, 25354)
set_w(0x555555558699, -11047)
set_w(0x555555558661, -8833)
set_w(0x555555558668, -16456)
set_w(0x555555558122, -6976)
set_b(0x555555558399, 97)
set_b(0x5555555583A0, 60)
set_b(0x55555555870C, 19)
set_b(0x555555558715, 109)
set_b(0x5555555582DA, -118)
set_b(0x5555555582DE, -19)
set_b(0x5555555582E3, -73)
set_b(0x5555555587BD, 39)
set_d(0x5555555587C2, 941162496)
set_b(0x5555555587C6, -123)
set_b(0x555555558139, -43)
set_b(0x555555558142, 69)
set_b(0x555555558692, 3)
set_b(0x555555558696, 98)
set_b(0x55555555869B, -119)
set_b(0x5555555584F0, 78)
set_d(0x5555555584F5, -1200103448)
set_b(0x5555555584F9, 102)
set_b(0x555555558663, -119)
set_b(0x55555555866A, 104)
set_b(0x555555558210, -16)
set_w(0x555555558212, -18085)
set_w(0x555555558217, 11715)
set_b(0x555555558219, -39)

# 3. Walk the linked list to recover the 12 addresses
v22 = (-16657) & 0xFFFF
v48 = 23130 & 0xFFFFFFFF
v25 = 32149 ^ 0x7C31

inputs = []

for step in range(12):
    addr_input = v25 + 0x4000
    inputs.append(hex(addr_input))
    
    v28 = buf[v25] ^ (v25 >> 3)
    low_v48 = v48 & 0xFFFF
    v32 = (((low_v48 - 90) & 0xFF) % 7) + 1
    v31 = (v25 ^ (buf[v25 + 7] ^ ((76 - v22) & 0xFF))) & 0xFFFF
    
    if v28 == 0xC1:
        v41 = ((v31 ^ buf[v25 + 4]) ^ 0x6D) & 0xFF
        idx1 = (2 * v41 + 129) & 0x7FF
        idx2 = (2 * v41 + 128) & 0xFFFF
        v42 = (4919 * v41) ^ ((buf[idx1] << 8) | buf[idx2])
        v34 = (v42 ^ 0xA55A) & 0xFFFF
    elif v28 == 0xC0:
        v43 = (buf[v25 + 6] << 8) | buf[v25 + 5]
        v34 = (~rol2(v43, v32)) & 0xFFFF
    elif v28 == 0xC2:
        v33 = (v25 + 2) & 0xFFFF
        v34 = (v22 ^ (buf[v25 + 3] | (buf[v33] << 8))) & 0xFFFF
    else:
        v33 = (v25 + 2) & 0xFFFF
        v34 = (v25 + (low_v48 ^ (buf[v25 + 1] | (buf[v33] << 8)))) & 0xFFFF
        
    v22 = (v22 - 273) & 0xFFFF
    high_v48 = (((v48 >> 16) & 0xFFFF) + 573) & 0xFFFF
    low_v48 = (low_v48 + 257) & 0xFFFF
    v48 = (high_v48 << 16) | low_v48
    v25 = v34

print("The 12 addresses to enter:")
for i, addr in enumerate(inputs, 1):
    print(f"Node {i:2d}: {addr}")

```

The 12 recovered addresses:

| Step | Offset (`v25`) | Address to enter |
| --- | --- | --- |
| **1** | `0x01a4` | `0x41a4` |
| **2** | `0x02f0` | `0x42f0` |
| **3** | `0x0143` | `0x4143` |
| **4** | `0x036c` | `0x436c` |
| **5** | `0x021d` | `0x421d` |
| **6** | `0x04a8` | `0x44a8` |
| **7** | `0x00f6` | `0x40f6` |
| **8** | `0x055b` | `0x455b` |
| **9** | `0x0317` | `0x4317` |
| **10** | `0x068c` | `0x468c` |
| **11** | `0x025a` | `0x425a` |
| **12** | `0x073d` | `0x473d` |

<img width="1280" height="1295" alt="image" src="https://github.com/user-attachments/assets/cbfaa965-407f-4a37-af0a-361516ab7de9" />

### Getting the flag

Pipe the 12 addresses into the program with `printf`:

```bash
printf "0x41a4\n0x42f0\n0x4143\n0x436c\n0x421d\n0x44a8\n0x40f6\n0x455b\n0x4317\n0x468c\n0x425a\n0x473d\n" | ./borrowed_memory.bdsec
```

The program accepts all 12 addresses and prints the flag:

```text
        _________________________________________
       /                                         \
      /          B D S e c   C T F   2 0 2 6      \
     /_____________________________________________\
     |                                             |
     |              BORROWED MEMORY                |
     |                                             |
     |        0x???? -> 0x???? -> 0x????           |
     |_____________________________________________|

Return what was borrowed.
> > > > > > > > > > > > [+] BDSEC{p01nt3rs_l13_bUt_0ffs3ts_r3m3mb3r}
```

<img width="1452" height="351" alt="image" src="https://github.com/user-attachments/assets/0845542e-5c4d-4627-ab75-42d68f7f4498" />

**Flag:** `BDSEC{p01nt3rs_l13_bUt_0ffs3ts_r3m3mb3r}`

## Takeaways

* A "linked list" in a stripped binary often appears in the decompiler as a pile of unrelated globals. Recognizing that they are fields of one structure unlocks the whole challenge.
* When the checker is deterministic and self-contained, re-implement it in Python instead of fighting it in the debugger.
