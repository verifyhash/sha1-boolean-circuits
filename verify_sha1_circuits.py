#!/usr/bin/env python3
import hashlib, json, os, random, struct

H0 = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
K = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]

def sha1_compress(H, M):
    rotl = lambda x, n: ((x << n) | (x >> (32 - n))) & 0xffffffff
    W = list(M) + [0]*64
    for t in range(16, 80): W[t] = rotl(W[t-3]^W[t-8]^W[t-14]^W[t-16], 1)
    a,b,c,d,e = H
    for t in range(80):
        f = ((b&c)^((~b&0xffffffff)&d)) if t < 20 else ((b^c^d) if (t < 40 or t >= 60) else ((b&c)^(b&d)^(c&d)))
        tmp = (rotl(a,5) + f + e + K[t//20] + W[t]) & 0xffffffff
        e,d,c,b,a = d,c,rotl(b,30),a,tmp
    return [(x+y)&0xffffffff for x,y in zip(H,[a,b,c,d,e])]

def pad(msg):
    assert len(msg) <= 55
    return list(struct.unpack(">16I", msg + b"\x80" + b"\x00"*(55-len(msg)) + struct.pack(">Q", len(msg)*8)))

def parse_slp(path, fiv):
    wid = {f"x{i+1}": i for i in range(512)} if fiv else {**{f"iv{i+1}": i for i in range(160)}, **{f"x{i+1}": 160+i for i in range(512)}}
    nin = 512 if fiv else 672
    gates, cnt = [], {"AND":0,"XOR":0,"XNOR":0}
    gd, ad = [0]*nin, [0]*nin; inslp = False
    with open(path) as f:
        for raw in f:
            s = raw.strip()
            if not s or s.startswith("#"): continue
            if s == "begin SLP": inslp = True; continue
            if s == "end SLP": inslp = False; continue
            if not inslp: continue
            op, dst, a, b = s.split()
            assert op in cnt and dst not in wid
            ia, ib = wid[a], wid[b]; wid[dst] = nin + len(gates)
            gates.append((op, ia, ib)); cnt[op] += 1
            gd.append(max(gd[ia], gd[ib]) + 1)
            ad.append(max(ad[ia], ad[ib]) + (1 if op == "AND" else 0))
    oids = [wid[f"y{i+1}"] for i in range(160)]
    live = set(oids)
    for i in range(len(gates)-1, -1, -1):
        if (nin+i) in live: live.add(gates[i][1]); live.add(gates[i][2])
    assert sum(1 for i in range(len(gates)) if (nin+i) not in live) == 0
    return nin, gates, oids, cnt, max(gd[o] for o in oids), max(ad[o] for o in oids)

def ev(nin, gates, oids, fiv, Hs, Ms):
    n = len(Hs); mask = (1 << n) - 1; vals = [0]*(nin + len(gates))
    if fiv:
        for w in range(16):
            for b in range(32):
                v = 0
                for k in range(n):
                    if (Ms[k][w]>>b)&1: v |= (1<<k)
                vals[w*32+b] = v
    else:
        for w in range(5):
            for b in range(32):
                v = 0
                for k in range(n):
                    if (Hs[k][w]>>b)&1: v |= (1<<k)
                vals[w*32+b] = v
        for w in range(16):
            for b in range(32):
                v = 0
                for k in range(n):
                    if (Ms[k][w]>>b)&1: v |= (1<<k)
                vals[160+w*32+b] = v
    for i, (op, a, b) in enumerate(gates):
        if op == "AND": vals[nin+i] = vals[a] & vals[b]
        elif op == "XOR": vals[nin+i] = vals[a] ^ vals[b]
        else: vals[nin+i] = (vals[a] ^ vals[b]) ^ mask
    return [[sum((((vals[oids[w*32+b]]>>k)&1)<<b) for b in range(32)) for w in range(5)] for k in range(n)]

def main():
    root = os.path.dirname(os.path.abspath(__file__))
    idx = json.load(open(os.path.join(root, "circuits", "index.json")))
    rng = random.Random(0x5A1C17)
    msgs = [b"", b"abc", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[:55]]
    for row in idx["circuits"]:
        fiv = row["fixed_iv"]
        nin, gates, oids, cnt, gd, ad = parse_slp(os.path.join(root, row["file"]), fiv)
        tot = sum(cnt.values())
        assert (nin, tot, cnt["AND"], cnt["XOR"], cnt["XNOR"], gd, ad) == (row["inputs"], row["total_gates"], row["and_gates"], row["xor_gates"], row["xnor_gates"], row["gate_depth"], row["and_depth"])
        Hs, Ms = [], []
        for k in range(256):
            H = list(H0) if (fiv or k < 3) else ([0]*5 if k == 3 else ([0xffffffff]*5 if k == 4 else [rng.getrandbits(32) for _ in range(5)]))
            M = pad(msgs[k]) if k < 3 else ([0]*16 if k == 3 else ([0xffffffff]*16 if k == 4 else [rng.getrandbits(32) for _ in range(16)]))
            Hs.append(H); Ms.append(M)
        got = ev(nin, gates, oids, fiv, Hs, Ms)
        for k in range(256):
            ref = sha1_compress(Hs[k], Ms[k])
            if k < 3: assert "".join(f"{w:08x}" for w in ref) == hashlib.sha1(msgs[k]).hexdigest()
            assert got[k] == ref
        mut = list(gates); mid = len(mut)//2; op, ia, ib = mut[mid]
        mut[mid] = ("XNOR" if op == "XOR" else "XOR", ia, ib)
        assert ev(nin, mut, oids, fiv, Hs[:4], Ms[:4]) != [sha1_compress(Hs[k], Ms[k]) for k in range(4)]
        print(f"[PASS] {row['name']:32s}: {tot:6d}g ({cnt['AND']:5d}A, 0 NOT) | GD={gd:4d} | AD={ad:4d} | 256/256 + hashlib + mutation OK")
    print(f"ALL {len(idx['circuits'])} SHA-1 CIRCUITS VERIFIED.")
if __name__ == "__main__": main()
