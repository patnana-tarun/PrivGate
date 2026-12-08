"""
make_parity.py
----------------------------------------------------------------------------
Writes the C/Python parity file for tests/test_ml_parity.c (AT-7):

  python3 tools/ml/make_parity.py OUT.tsv [N=10000]

Standard library only (no numpy / sklearn): the Python model is
features.py + tools/ml/model.json, evaluated exactly as C evaluates it.
Samples are GENERATED here (every synthetic family + edge cases: NULL and
empty keys, 0..8-byte values, values longer than 512 bytes, non-ASCII and
control bytes, JSON / C escapes, long keys). OUT belongs in the build folder
and is never committed.

Format (tab separated, fields hex-encoded so any byte is safe):
  # model <name>
  # features <name0>,<name1>,...
  # thresholds 0.30 0.50
  <key hex | '-' for NULL | '.' for empty> <value hex> <should_score 0/1>
      <python probability %.17g> <family>
----------------------------------------------------------------------------
"""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import features as F   # noqa: E402
import gen_data as G   # noqa: E402

SEED = 3


def edge_cases(rng, count):
    """Hand-shaped corner cases, cycling through the kinds below."""
    out = []
    kinds = ["empty", "short", "len8", "long", "huge", "nonascii", "control",
             "escapes", "allbytes", "longkey", "keycase", "numberish", "repeat"]
    fams = list(G.FAMILIES)
    i = 0
    while len(out) < count:
        kind = kinds[i % len(kinds)]
        i += 1
        fam = rng.choice(fams)
        base = G.FAMILIES[fam][1](rng).encode("latin-1")
        key = rng.choice([None, b"", b"diag_blob", b"api_key", b"x"])
        if kind == "empty":
            val = b""
        elif kind == "short":
            val = base[:rng.randint(1, 7)]
        elif kind == "len8":
            val = (base * 8)[:8]
        elif kind == "long":
            val = (base * 40)[:rng.randint(513, 900)]
        elif kind == "huge":
            val = bytes(rng.getrandbits(7) + 32 for _ in range(rng.randint(500, 2000)))
        elif kind == "nonascii":
            val = "".join(rng.choice("éüßøñ€中文ä") for _ in range(rng.randint(4, 30))).encode("utf-8") + base
        elif kind == "control":
            val = bytes(rng.choice([0, 1, 9, 10, 13, 27, 127, 128, 255]) for _ in range(rng.randint(1, 8))) + base
        elif kind == "escapes":
            val = base[:10] + rng.choice([b'\\"', b"\\n", b"\\u00e9", b"\\\\", b"%2F", b"&amp;"]) + base[10:]
        elif kind == "allbytes":
            val = bytes(range(256)) if rng.random() < 0.5 else bytes(rng.getrandbits(8) for _ in range(rng.randint(8, 600)))
        elif kind == "longkey":
            key = b"k" * rng.randint(500, 700) + rng.choice([b"secret", b"", b"sig"])
            val = base
        elif kind == "keycase":
            key = rng.choice([b"SIGNAL", b"Sign", b"sig", b"XSIG", b"Api-KEY", b"PassWord", b"design", b"sig_n", b"Session-Token", b"\xffkey"])
            val = base
        elif kind == "numberish":
            val = rng.choice([b"12345678", b"-12345678.5", b"+1.5e10", b"1e", b"12345678e+", b"1.2.3.4.5", b"00000000000", b".5", b"-", b"+", b"1234567x", b"true", b"null", b"FALSE"]) * rng.randint(1, 3)
        else:  # repeat
            val = bytes([rng.getrandbits(7) + 32]) * rng.randint(1, 600)
        out.append(("edge_" + kind, key, val))
    return out


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: make_parity.py OUT.tsv [N]")
    path = sys.argv[1]
    total = int(sys.argv[2]) if len(sys.argv) > 2 else 10000
    with open(os.path.join(HERE, "model.json")) as fh:
        model = json.load(fh)
    if model["feature_names"] != F.FEATURE_NAMES:
        sys.exit("model.json was exported for different features: re-run training")
    rng = random.Random(SEED)
    n_fam = len(G.FAMILIES)
    per_family = (total * 3 // 4) // n_fam
    samples = [(fam, k, v) for fam, k, v, _ in G.generate(per_family, SEED)]
    samples += edge_cases(rng, total - len(samples))
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as fh:
        fh.write("# model %s\n" % model["model"])
        fh.write("# features %s\n" % ",".join(F.FEATURE_NAMES))
        fh.write("# thresholds 0.30 0.50\n")
        for fam, key, val in samples:
            p = F.score(model, key, val)
            ks = "-" if key is None else ("." if key == b"" else key.hex())
            fh.write("%s\t%s\t%d\t%.17g\t%s\n" % (ks, val.hex() or ".",
                                                 1 if F.should_score(val) else 0,
                                                 p, fam))
    print("[ml-parity] wrote %d samples (%d families + edge cases) to %s"
          % (len(samples), n_fam, path))


if __name__ == "__main__":
    main()
