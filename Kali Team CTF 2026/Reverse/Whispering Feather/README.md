# Whispering Feather

**Event:** Kali Team CTF 2026 · **Category:** Reverse Engineering · **Tools:** QEMU (aarch64), GDB-multiarch, IDA Pro / Ghidra

**Flag:** `KaliTeam{p0lyg1ot_b3h1nd_th3_m1rr0r}`

---

## 1. Static analysis and strategy

The first step in any reversing challenge is to load the binary into a decompiler such as **IDA Pro** or **Ghidra** and see what it does.

From IDA's pseudocode, the logic is:

1. **Read input:** the program asks for a string (the *seals*).
2. **Length check:** it counts the characters and checks whether the length is **51**.

   ```c
   if ( v4 != 51 )
     goto LABEL_48; // jumps to the error message
   ```

3. **Build the expected key:** a long series of operations (XOR, bit shifts, loops) over static arrays produces a reference string. A telltale sign is `qmemcpy(v143, "wing-", 5);`, so the string always starts with `wing-`.
4. **Compare:** the user's 51-character string is compared with the generated one using vector instructions (such as `veorq_s8` on ARM64).

### Why dynamic debugging?

The key-generation code is convoluted, and re-implementing it in Python or C would be slow.

But there is a weakness in the design: **however complex the generation is, the program must eventually place the real key in memory (RAM/stack) to compare it with our input.**

**Idea:** instead of solving the math, stop the program with a debugger (GDB) right before the comparison and read the expected answer out of its memory.

---

## 2. Choosing the breakpoint

To read memory at the right moment, the program has to be paused at the right place. The ideal spot is right after the length check.

**Why `0x4005E4`?**

1. In IDA, find the C code for the length check: `if ( v4 != 51 )`.
2. Press **TAB** to switch from pseudocode to assembly.
3. The check corresponds to this instruction:

   ```assembly
   .text:00000000004005E4  B.NE  loc_40083C
   ```

   `B.NE` (Branch if Not Equal) means "if the length is not 51, jump to the error path".
4. The address column shows `0x4005E4`, so that is where I tell GDB to stop.

---

## 3. Dynamic debugging and reading the key from the stack

### Step 3.1: attach the debugger

The binary is ARM64, so I run it under QEMU with a GDB stub:

```bash
# Terminal 1
qemu-aarch64 -g 1234 ./whispering_feather
```

Connect GDB and set the breakpoint:

```gdb
# Terminal 2
target remote localhost:1234
b *0x4005E4
c
```

<img width="612" height="283" alt="image" src="https://github.com/user-attachments/assets/7c36e91d-9d59-4a7e-9d31-f4b6c5dc724e" />

### Step 3.2: why type exactly 51 characters?

In Terminal 1 the program prompts `Present the three seals:`. The input must be **exactly 51 characters** (I used 51 `A`s).

<img width="1453" height="332" alt="image" src="https://github.com/user-attachments/assets/75fb2002-c546-4f14-b4d2-121307ba99e3" />

**Reason:**

* The breakpoint is on the length check against 51.
* With a wrong length (say 10 characters) the program rejects the input immediately and exits early.
* 51 `A`s act as a decoy that gets us past the length check into the comparison routine, where the program generates the real key.

<img width="887" height="137" alt="image" src="https://github.com/user-attachments/assets/debb5d87-07d6-4017-8ea1-8b7c201c06bb" />

### Step 3.3: locating the key in memory

After the 51 `A`s are entered the breakpoint fires and the program freezes at `0x4005E4`. Disassemble around it to see what comes next:

```gdb
disass $pc-0x20, $pc+0x20
```

<img width="712" height="436" alt="image" src="https://github.com/user-attachments/assets/a54a26f2-9ac4-4309-b29b-a5c696217975" />

(This disassembles from 0x20 bytes before the program counter `$pc` to 0x20 bytes after.)

The relevant output:

```assembly
0x4005e8:  ldp  q0, q1, [sp, #544]
0x4005ec:  add  x8, sp, #0x220
```

**Reading it:**

* `sp` is the stack pointer.
* `ldp` (Load Pair) loads data from `[sp, #544]` (that is, `$sp + 544`) into `q0, q1`, to be passed to the comparison.
* Whatever is about to be compared with our 51 `A`s must be the **real key**, so the real key lives at `$sp + 544`.

### Step 3.4: extract it

Use GDB's `x` (examine memory) command:

* `x/51sb`: print **51** characters as a **s**tring in **b**yte units
* starting at `$sp + 544`

```gdb
x/51sb $sp + 544
```

GDB prints the string stored there:

`wing-CSBWUGKJGUHGSGJ4F5XB:037413d7:7b456423ebd50c2f`

<img width="997" height="637" alt="image" src="https://github.com/user-attachments/assets/23cf407f-c8f1-4e67-a4ab-12d86d573381" />

---

## 4. Conclusion

1. Quit GDB and run the program normally.
2. Enter the recovered string `wing-CSBWUGKJGUHGSGJ4F5XB:037413d7:7b456423ebd50c2f`.
3. The program prints `Correct` and decrypts the real flag: `KaliTeam{p0lyg1ot_b3h1nd_th3_m1rr0r}`.

<img width="1447" height="142" alt="image" src="https://github.com/user-attachments/assets/28c64c24-90e6-4ab0-aa21-671e44826f06" />

## Takeaways

* When a check compares input against a value the program computes itself, you do not need to understand how the value is computed. Stop right before the comparison and read it from memory.
* Cross-architecture targets are approachable with `qemu-user` plus `gdb-multiarch`.
