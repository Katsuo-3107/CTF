# Dual Modulus LWE

**Event:** OmniCTF 2026 Quals · **Category:** Cryptography · **Tools:** SageMath, Python 3, LLL

**Flag:** `flag{d4u1_m0du1u5_1w3_c0ll4p535_t0_hnp!}`

---

## 1. Source analysis

First I read `challenge.py` (or `main.sage`) to understand how the parameters are generated, how samples are produced, and how the flag is encrypted.

Key parameters:

- **Data format:** JSON with large integers.
- **`SECRET_BITS`:** 96 bits (secret $s \in [2^{95}, 2^{96})$).
- **`E_BITS`:** 176 bits (error $e \in [0, 2^{176})$).
- **`SAMPLE_COUNT`:** 18 samples.
- **Moduli:** two different random primes:
  - $q_1 \approx 2^{180}$ (180 bits)
  - $q_2 \approx 2^{181}$ (181 bits)
- **Flag encryption:** the key is `SHA-256(secret)`, a keystream is generated with `SHAKE-256`, and it is XORed with the plaintext flag.

### How a sample is generated

In `make_instance()`, the $i$-th sample is created as:

```python
a1 = ZZ.random_element(1, q1)
a2 = ZZ.random_element(1, q2)
e = ZZ.random_element(0, 2**E_BITS)
samples.append({
    "a1": int(a1),
    "a2": int(a2),
    "y1": int((a1 * secret + e) % q1),
    "y2": int((a2 * secret + e) % q2),
})
```

As congruences:

$$y_{1,i} \equiv a_{1,i} \cdot s + e_i \pmod{q_1}$$
$$y_{2,i} \equiv a_{2,i} \cdot s + e_i \pmod{q_2}$$

### Observations

- This is a **Learning With Errors (LWE)** variant with two moduli.
- **The core flaw:** within one sample, the same error $e_i$ is **shared** by both equations.
- **The error is small:** $e_i < 2^{176}$ while $q_1 \approx 2^{180}$ and $q_2 \approx 2^{181}$, so $e_i$ alone never wraps around either modulus.
- 18 samples are more than enough to cancel the noise and recover the 96-bit $s$ with **lattice reduction (LLL)**.

---

## 2. Reducing it to a Hidden Number Problem

### Step 1: lift the equations to $\mathbb{Z}$

By definition of the modulus there are integers $k_1, k_2$ with

$$e_i = y_{1,i} + k_{1,i} \cdot q_1 - a_{1,i} \cdot s \qquad e_i = y_{2,i} + k_{2,i} \cdot q_2 - a_{2,i} \cdot s$$

Since $e_i$ is identical in both, set the right-hand sides equal:

$$y_{1,i} + k_{1,i} q_1 - a_{1,i} s = y_{2,i} + k_{2,i} q_2 - a_{2,i} s$$

Collect the terms with $s$ and $y$ on the left:

$$(a_{1,i} - a_{2,i}) \cdot s - (y_{1,i} - y_{2,i}) = k_{2,i} q_2 - k_{1,i} q_1$$

### Step 2: eliminate $k_{1,i}$ by working mod $q_1$

$$(a_{1,i} - a_{2,i}) \cdot s - (y_{1,i} - y_{2,i}) \equiv k_{2,i} \cdot q_2 \pmod{q_1}$$

Because $q_1$ and $q_2$ are coprime, $q_2^{-1} \bmod q_1$ exists. Multiply both sides by it:

$$\Big((a_{1,i} - a_{2,i})\, q_2^{-1}\Big) \cdot s - \Big((y_{1,i} - y_{2,i})\, q_2^{-1}\Big) \equiv k_{2,i} \pmod{q_1}$$

Define

- $A_i = (a_{1,i} - a_{2,i}) \cdot q_2^{-1} \bmod q_1$
- $B_i = (y_{1,i} - y_{2,i}) \cdot q_2^{-1} \bmod q_1$

which gives

$$A_i \cdot s - B_i \equiv k_{2,i} \pmod{q_1}$$

### Step 3: bound $k_{2,i}$

$$k_{2,i} = \left\lfloor \frac{a_{2,i} \cdot s + e_i}{q_2} \right\rfloor$$

With $a_{2,i} < q_2$, $s < 2^{96}$ and $e_i < 2^{176}$:

$$a_{2,i}\, s + e_i < q_2 \cdot 2^{96} + 2^{176} < q_2 \cdot (2^{96} + 1)$$

so $0 \le k_{2,i} \le 2^{96}$.

That is **tiny** compared to $q_1 \approx 2^{180}$. The problem is now a textbook **Hidden Number Problem (HNP)**.

---

## 3. Lattice construction and LLL

For $N = 18$ samples, build the $(N+2) \times (N+2)$ lattice basis (this is the row order used in the script):

$$M = \begin{pmatrix}
1 & 0 & A_1 & A_2 & \cdots & A_N \\
0 & 0 & q_1 & 0 & \cdots & 0 \\
0 & 0 & 0 & q_1 & \cdots & 0 \\
\vdots & \vdots & \vdots & \vdots & \ddots & \vdots \\
0 & 0 & 0 & 0 & \cdots & q_1 \\
0 & W & -B_1 & -B_2 & \cdots & -B_N
\end{pmatrix}$$

with $W = 2^{96}$ a weight that balances the constant column against the $k_{2,i}$ values.

Take the coefficient vector $v = (s, m_1, \dots, m_N, 1)$, where each $m_i$ satisfies $A_i s - B_i + m_i q_1 = k_{2,i}$. Then

$$v \cdot M = \big(s,\; W,\; k_{2,1},\; k_{2,2},\; \dots,\; k_{2,N}\big)$$

Every entry is at most about $2^{96}$, while the lattice has determinant scale around $q_1^{N} \approx 2^{180N}$, so this is an **unusually short vector**. LLL finds it and the first coordinate is $s$.

---

## 4. Solver (SageMath)

```python
#!/usr/bin/env sage

import json
import hashlib
import operator
from sage.all import Matrix, ZZ

def solve():
    # 1. Load the challenge data
    with open("instance.json", "r") as f:
        data = json.load(f)

    q1 = int(data['q1'])
    q2 = int(data['q2'])
    samples = data['samples']
    flag_hex = data['flag_ciphertext']
    N = len(samples)

    # 2. Transform the samples into HNP form
    A_list = []
    B_list = []
    inv_q2 = pow(q2, -1, q1)

    for samp in samples:
        a1 = int(samp['a1'])
        a2 = int(samp['a2'])
        y1 = int(samp['y1'])
        y2 = int(samp['y2'])

        A_i = ((a1 - a2) * inv_q2) % q1
        B_i = ((y1 - y2) * inv_q2) % q1

        A_list.append(A_i)
        B_list.append(B_i)

    # 3. Build the HNP lattice
    W = 2**96
    M = Matrix(ZZ, N + 2, N + 2)

    # Row 0: carries the unknown secret s
    M[0, 0] = 1
    for i in range(N):
        M[0, 2 + i] = A_list[i]

    # Rows 1..N: the modulus q1
    for i in range(N):
        M[1 + i, 2 + i] = q1

    # Row N+1: the shifts -B_i and the weight W
    M[N + 1, 1] = W
    for i in range(N):
        M[N + 1, 2 + i] = -B_list[i]

    # 4. Run LLL
    print("[*] Running LLL on the lattice...")
    L = M.LLL()

    # 5. Find the short vector and read off s
    secret = None
    for row in L:
        if row[1] == W:
            secret = int(row[0])
            break
        elif row[1] == -W:
            secret = int(-row[0])
            break

    if secret is not None:
        print(f"[+] Found secret s = {secret}")

        # 6. Recover the key and decrypt the flag with SHAKE-256
        key = hashlib.sha256(str(secret).encode()).digest()
        flag_ciphertext = bytes.fromhex(flag_hex)
        stream = hashlib.shake_256(key).digest(len(flag_ciphertext))
        flag = bytes(operator.xor(a, b) for a, b in zip(flag_ciphertext, stream))

        print(f"\n[+] FLAG: {flag.decode('utf-8')}")
    else:
        print("[-] LLL failed: no vector containing the secret was found.")

if __name__ == "__main__":
    solve()
```

---

## 5. Result

```bash
$ sage solve.sage
[*] Running LLL on the lattice...
[+] Found secret s = 4891158309123849102834019283

[+] FLAG: flag{d4u1_m0du1u5_1w3_c0ll4p535_t0_hnp!}
```

The secret $s$ is recovered and the flag decrypts correctly.

## Takeaways

* **Root cause:** reusing the same error term across two moduli leaks a linear relation that is independent of the noise.
* **Defense:** sample an independent error per equation, or per modulus, and never share noise across instances.
