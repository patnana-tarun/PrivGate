"""
make_bigram_table.py
----------------------------------------------------------------------------
Builds the letter-pair cost table used by the "bigram_cost" and "word_frac"
features: cost[a][b] = round(-log2 P(b | a)), clipped to 0..15, estimated
from an English word list (add-one smoothing). Encoded as 676 hex digits
(row a, column b) so Python and C use the same INTEGER table (exact parity).

  python3 tools/ml/make_bigram_table.py [/usr/share/dict/words]

Prints the string; paste it into BIGRAM_COST in tools/ml/features.py and
common/pg_ml.c (it is not re-read at run time, so builds need no word list).
Standard library only.
----------------------------------------------------------------------------
"""
import math
import sys


def build(path):
    counts = [[1] * 26 for _ in range(26)]          # add-one smoothing
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            w = line.strip().lower()
            if not w.isascii() or not w.isalpha():
                continue
            for a, b in zip(w, w[1:]):
                counts[ord(a) - 97][ord(b) - 97] += 1
    out = []
    for row in counts:
        tot = sum(row)
        for c in row:
            out.append("%x" % min(15, int(round(-math.log2(c / tot)))))
    return "".join(out)


if __name__ == "__main__":
    table = build(sys.argv[1] if len(sys.argv) > 1 else "/usr/share/dict/words")
    for i in range(0, 676, 52):
        print('    "%s"' % table[i:i + 52])
