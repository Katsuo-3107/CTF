# Orbital-Strike-Cannon

**Event:** OmniCTF 2026 Quals · **Category:** Crypto / Math · **Tools:** Python 3, ncat, OpenSSL

**Flag:** `OmniCTF{Wemmbu_h4s_destroy3d_th3_law_hell_nawhh_where-is_you_eggcha~}`

---

## 1. Source analysis

I started by reading the challenge's Python source (`cannon.py`) to understand its math, its cipher and the flow of the service:

* **Environment:** Python 3, standard library only (`hashlib`, `json`, `secrets`, `dataclasses`).
* **Finite field:** all arithmetic is modulo the Mersenne prime $P = 2^{127} - 1$.
* **Octonion algebra:** the challenge builds an 8-dimensional octonion system (Cayley-Dickson construction) over $\mathbb{F}_P$. The key property noted in the source is that it is **non-associative**:

$$(R_i \times M_i) \times \alpha \neq R_i \times (M_i \times \alpha)$$

* **Broken RNG:** a Linear Congruential Generator

$$S_{n+1} = (u \cdot S_n + v) \bmod P$$

  The values $u$, $v$, $S_0$ are secret, but the public `rng_beacons` list in the JSON contains a series of this generator's outputs.
* **Satellite oracle:** 7 satellites return measurements, but only 5 are real (`REAL_SATELLITES = 5`); the other 2 are random noise.
* **Flag encryption:** **SHAKE-256** used as a stream cipher. The key is the SHA-256 of a byte string containing the initial parameters $[M_0, X_0, u, v]$.

### Observations

* Octonion multiplication is non-associative, but it is still **distributive**, so each state transition can be **linearized** into a $10 \times 10$ matrix over $\mathbb{F}_P$.
* The LCG outputs are leaked in `rng_beacons`. Three consecutive values $S_0, S_1, S_2$ are enough to solve for $u$ and $v$.
* The 2 noisy satellites can be handled by trying pairs of satellites and running Gaussian elimination on each combination.

---

## 2. Probing the server

Connecting with `ncat`:

```bash
ncat --ssl <instance-host> 1337
```

The server prints an `ORBITAL STRIKER CANNON` banner and the full telemetry as JSON (including $P$, $\alpha$, $\beta$, `outer_a`, `rng_beacons`, the `satellites` and the `ciphertext`), then waits for a `firing code`.

A wrong code causes an "unstable kernel collapse detected" error and the server drops the connection.

<img width="1810" height="906" alt="image" src="https://github.com/user-attachments/assets/3056cde2-a2d9-4b56-aa22-07f0acd317c1" />

---

## 3. Breaking it

### Step 1: recover the LCG ($u$ and $v$)

Take the first three beacons $S_0, S_1, S_2$:

$$S_1 = (u \cdot S_0 + v) \bmod P$$
$$S_2 = (u \cdot S_1 + v) \bmod P$$

Subtract to eliminate $v$:

$$S_2 - S_1 = u \cdot (S_1 - S_0) \pmod P$$

$$\Rightarrow u = (S_2 - S_1)\,(S_1 - S_0)^{-1} \bmod P, \qquad v = S_1 - u \cdot S_0 \bmod P$$

### Step 2: linearize the state transitions

Each state $i$ consists of an octonion vector $M_i \in \mathbb{F}_P^8$ and a coordinate $X_i \in \mathbb{F}_P$. Octonion multiplication is linear in each argument, so I build a $10 \times 10$ transition matrix that expresses $[M_i, X_i, 1]$ as an affine function of the initial state $[M_0, X_0, 1]$.

### Step 3: remove satellite noise and solve the linear system

Each satellite sample has the form

$$\text{Sample} = \text{mask} \cdot (\text{basis} \cdot F_i) + \text{bias} \pmod P$$

with $F_i = [M_i, X_i, X_{i+1}, X_{i+2}]$. Because $F_i$ depends linearly on $[M_0, X_0]$, every measurement yields one linear equation in the 9 unknowns $[M_0^{(0..7)}, X_0]$.

I iterate over pairs of satellites and run **Gaussian elimination** over $\mathbb{F}_P$. The pair of real satellites produces a unique, consistent solution for $M_0$ and $X_0$.

---

## 4. Solve and result

`Script_decript_cannon.py` automates the whole chain:

1. Open an SSL connection to the instance.
2. Parse the telemetry JSON.
3. Compute $u$ and $v$ from `rng_beacons`.
4. Build the transition matrices and the linear systems for all 7 satellites.
5. Run Gaussian elimination, discarding the 2 noisy satellites, to obtain $M_0$ and $X_0$.
6. Rebuild the SHA-256 key from `moon0 + [x0, u, v]`, decrypt the flag with the SHAKE-256 stream, and compute the `firing_code`.
7. Send the `firing_code` to the server to get `LOCK CONFIRMED`.

**Recovered values:**

* **LCG parameters:**
  * $u = 91494671799922103210155029689383592639$
  * $v = 120339847901033753724758095256937071221$
* **Initial orbit state:** $X_0 = 10563564651973304801376431282413509545$
* **Firing code:** `de878eb17b40b44ebb47c9f3f9e10bdf`
* **Server response:** `LOCK CONFIRMED. CANNON FIRED.`

<img width="1261" height="490" alt="image" src="https://github.com/user-attachments/assets/58141c35-9bec-4a66-b039-6c120c847975" />

**Flag:** `OmniCTF{Wemmbu_h4s_destroy3d_th3_law_hell_nawhh_where-is_you_eggcha~}`

## Takeaways

* **Root cause:** publishing consecutive outputs of a linear generator lets anyone recompute its parameters from three values. Fancy algebra on top (octonions) does not help when it is still linear.
* **Defense:** use a cryptographically secure RNG and never publish raw generator state.
