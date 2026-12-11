# SHA-1 Boolean Circuits: 53,309 Gates (10,552 ANDs) and AND-Depth 504

Verified straight-line Boolean circuits strictly over the 2-input gate basis `{AND, XOR, XNOR}` (**zero `NOT` gates, zero dead gates**) implementing the **FIPS 180-4 SHA-1 compression function** (both fixed-IV `SHA1-Input512` and variable-IV `SHA1-IV160+Input512`).

## Headline Results & Literature Comparison

| Circuit / Source | Total Gates | AND | XOR | XNOR | NOT | Gate Depth | AND-Depth | Notes |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **ZKBoo (USENIX Sec. 2016, Sec. 5.1 & fn. 9)** | — | **~11,355** | — | — | — | — | — | Giacomelli–Madsen–Orlandi: `40 AND32 + 372 XOR32 + 325 ADD32` (`40×32 + 325×31 = 11,355` ANDs with `(n-1)`-AND adders; no gate list published) |
| **Bristol (`sha-1.txt`, fixed IV)** | **106,601** | **37,300** | 24,166 | 0 | 45,135 | — | — | Smart et al. (2012) classic Bristol benchmark |
| **`sha1_input512_min_gate`** *(this release)* | **53,309** | **10,552** | 37,108 | 5,649 | **0** | **6,670** | **2,163** | Smallest fixed-IV gate & AND count in this release (**-803 ANDs / -7.1% vs ZKBoo**; -26,748 ANDs, -53,292 total gates, -45,135 INV vs Bristol) |
| **`sha1_input512_balanced_bk`** *(this release)* | **79,041** | **26,768** | 41,124 | 11,149 | **0** | **1,382** | **659** | Fixed-IV pipelined Brent-Kung (4.83x lower GD, 3.28x lower AD vs min_gate) |
| **`sha1_input512_min_ad`** *(this release)* | **90,143** | **34,164** | 44,849 | 11,130 | **0** | **997** | **504** | Lowest fixed-IV depth in this release (GD=997, AD=504 = 6.30 AD/round) |
| **`sha1_iv160_input512_min_gate`** *(this release)* | **55,384** | **10,953** | 38,641 | 5,790 | **0** | **6,711** | **2,165** | Smallest variable-IV (672-in) gate & AND count in this release (**-402 ANDs / -3.5% vs ZKBoo**) |
| **`sha1_iv160_input512_balanced_bk`** *(this release)* | **80,783** | **27,276** | 42,321 | 11,186 | **0** | **1,431** | **661** | Variable-IV pipelined Brent-Kung |
| **`sha1_iv160_input512_min_ad`** *(this release)* | **91,892** | **34,682** | 46,024 | 11,186 | **0** | **1,052** | **509** | Lowest variable-IV depth in this release (GD=1,052, AD=509) |

All six circuits pass 256-vector bitsliced verification against FIPS 180-4 and Python `hashlib.sha1`, with zero dead gates, zero `NOT` gates, and must-fail mutation controls. No claim of proven global lower-bound optimality is made; descriptions refer to trade-offs among the circuits in this release.

## Architectural & Mathematical Summary

1. **Zero-AND Message Schedule & Exact Bit-Heap Compression:** SHA-1's message expansion `W[16..79]` is purely linear (`0` ANDs, `AD = 0`), and every round addition `ROTL5(a) + f_t(b,c,d) + e + K_t + W[t]` is compressed via exact column-DP bit-heaps with `0-AND` constant-1 splitting, 2-gate/3-gate `FA1`, and automatic `K_t` vs `(3 - K_t) mod 2^32` polarity negation (aligned with Rosenbaum ePrint 2026/3158).
2. **Round-79 & Fixed-IV Fusion:** Fuses `H[0]` directly into round 79, and exploits constant `a..e` folding in fixed-IV rounds `0..3` (`-401` ANDs relative to variable IV).
3. **Pipelined `f_t + e + W[t] + K_t` Off-Critical-Path Execution:** Because `f_t(b, c, d)` depends only on `b = a_{t-1}` (1 round early) and `e + W[t] + K_t` is ready 4 rounds early, `pre_all = (e + W[t] + K_t) + f_t` runs in parallel with `a_t`, reducing the critical path of each round to a single 2-operand Sklansky addition (`AD = 504` across 80 rounds = `6.30 AD/round`, `GD = 997`).

## References

- **FIPS PUB 180-4** (2015), *Secure Hash Standard (SHS)*, `doi:10.6028/NIST.FIPS.180-4`.
- **I. Giacomelli, J. Madsen & C. Orlandi** (2016), *ZKBoo: Faster Zero-Knowledge for Boolean Circuits*, USENIX Security 2016, Sec. 5.1 & footnote 9 (`40 AND32 + 372 XOR32 + 325 ADD32 ≈ 11,355` ANDs).
- **N. Smart et al.** (2012), *Bristol Circuit Archive* (`sha-1.txt`: `37,300` AND, `24,166` XOR, `45,135` INV = `106,601` gates).
- **I. Rosenbaum** (IACR ePrint 2026/3158), *Exact Multiplicative Complexity of k-Word Modular Addition*; **J. Boyar & R. Peralta** (2005), *The Exact Multiplicative Complexity of the Hamming Weight Function* (ePrint 2005/402); **J. Sklansky** (1960); **R. P. Brent & H. T. Kung** (1982).

## Reproducibility & Verification

```bash
sha256sum -c SHA256SUMS
python3 verify_sha1_circuits.py
```

## License

MIT License. See `LICENSE`.
