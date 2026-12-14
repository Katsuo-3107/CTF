# Hextrap

**Event:** V1T CTF 2026 · **Category:** Cryptography

**Flag:** `v1t{six_twists_one_smooth_order}`

## 1. Overview

We get a standard-looking RSA ciphertext together with the public exponent $e$ and a large modulus $n$. At first glance the setup looks normal, but $n$ was built in a special way that leaves a fatal weakness in its prime factors $p$ and $q$.

## 2. The mathematical flaw

The flag itself (`six_twists_one_smooth_order`) gives away the weakness. The primes of $n$ were generated so that an elliptic curve over the finite field $\mathbb{F}_p$ has a **smooth order**: the number of points on the curve is a product of many small primes.

When the order of an elliptic curve is $B$-smooth, **Lenstra's Elliptic Curve Method (ECM)** applies. Multiply a point on the curve by a large scalar that is a product of small prime powers: the scalar multiplication reaches the "point at infinity" modulo $p$ but *not* modulo $q$.

Point addition requires a modular inverse of the slope's denominator. At the exact moment one prime hits the point at infinity, that inversion fails, and $\gcd(\text{denominator}, n)$ returns the prime factor $p$ itself.

## 3. Exploitation strategy

Instead of relying on heavy external math libraries such as SageMath, a lightweight pure-Python solution works:

1. **Build a smooth multiplier.** Compute a large scalar $M$ as the product of all prime powers up to a bound (for example $2^{15}$).
2. **Pick curves.** Use curves of the form $y^2 = x^3 + D$ and try successive values of $D$.
3. **Set the trapdoor inverse.** Redefine the modular inverse used in point addition. Instead of just raising an error on a failed inversion, check whether $1 < \gcd(\text{denominator}, n) < n$. As soon as it holds, catch it and return the factor $p$.
4. **Decrypt.** Once $p$ is known, compute $q = n / p$ and $\phi = (p-1)(q-1)$, derive the private exponent $d$, and decrypt the PKCS1_OAEP ciphertext to get the flag.

Solver: [`ScriptHexTrap.py`](./ScriptHexTrap.py)

## Takeaways

* **Root cause:** primes chosen so that a related group order is smooth. Smooth group orders are what make ECM (and Pollard's $p-1$) efficient.
* **Defense:** generate RSA primes with a vetted library; never construct them with structure.
