"""
eval_public.py
----------------------------------------------------------------------------
Out-of-domain benchmark (Part 4, layer 4): the PrivGate detector on the
labelled values of Samsung CredData (source code, not network payloads).

  .venv/bin/python tools/ml/eval_public.py [--repos N] [--jobs J] [--timeout S]
  (or: make ml-eval-public)

What it does:
  1. git clone --depth 1 https://github.com/Samsung/CredData into
     tools/ml/data_ext/ (ignored by tools/ml/.gitignore);
  2. picks the N repositories of its snapshot with the most labelled values
     (rows with GroundTruth T/F and ValueStart/ValueEnd), fetches each at the
     pinned commit (git fetch --depth 1) into data_ext/repos/ with a timeout;
  3. for each labelled row: reads the line, cuts the value, guesses the key
     (identifier just before the value) and scores it with features.py +
     model.json (the same numbers as the C code);
  4. writes ONLY aggregate numbers to results/ml/public_creddata.json.
     Values are never written anywhere and never used for training.

N < all repositories => the result is a PARTIAL run and is labelled so.
Downloaded repositories are only read as text, never built or executed.
Standard library only (+ git on PATH).
----------------------------------------------------------------------------
"""
import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import features as F   # noqa: E402

EXT = os.path.join(HERE, "data_ext")
CRED = os.path.join(EXT, "CredData")
REPOS = os.path.join(EXT, "repos")
OUT = os.path.join(ROOT, "results", "ml", "public_creddata.json")
KEY_RE = re.compile(rb"([A-Za-z_][A-Za-z0-9_.\-]*)[\"'\]\s]*[:=]{1,2}>?\s*[\"'(\[{]*\s*$")


def sh(cmd, cwd=None, timeout=120):
    return subprocess.run(cmd, cwd=cwd, timeout=timeout, check=True,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def crc_id(repo_id):
    import binascii
    return "%08x" % binascii.crc32(binascii.unhexlify(repo_id))


def load_rows():
    """meta rows with a label and a value position, grouped by meta id."""
    rows = {}
    for name in os.listdir(os.path.join(CRED, "meta")):
        if not name.endswith(".csv"):
            continue
        with open(os.path.join(CRED, "meta", name), newline="") as fh:
            for r in csv.DictReader(fh):
                if r["GroundTruth"] not in ("T", "F"):
                    continue
                if not r["ValueStart"] or not r["ValueEnd"]:
                    continue
                if r["LineStart"] != r["LineEnd"]:
                    continue
                rows.setdefault(name[:-4], []).append(r)
    return rows


def fetch(repo_id, url, timeout):
    """Shallow fetch of one repo at its pinned commit; True on success."""
    d = os.path.join(REPOS, repo_id[:16])
    if os.path.exists(os.path.join(d, ".fetched")):
        return d
    try:
        os.makedirs(d, exist_ok=True)
        sh(["git", "init", "-q"], d)
        sh(["git", "remote", "add", "origin", url], d)
        sh(["git", "-c", "protocol.version=2", "fetch", "-q", "--depth", "1",
            "origin", repo_id[:40]], d, timeout)
        sh(["git", "-c", "core.symlinks=false", "checkout", "-q", "FETCH_HEAD"], d, timeout)
        open(os.path.join(d, ".fetched"), "w").close()
        return d
    except Exception:
        return None


def file_index(repo_dir):
    """FileID (sha256(relpath)[:8], as CredData) -> path."""
    idx = {}
    for base, dirs, files in os.walk(repo_dir):
        if ".git" in dirs:
            dirs.remove(".git")
        for f in files:
            p = os.path.join(base, f)
            if os.path.islink(p):
                continue
            rel = os.path.relpath(p, repo_dir).replace("\\", "/")
            idx[hashlib.sha256(rel.encode()).hexdigest()[:8]] = p
    return idx


def guess_key(prefix):
    m = KEY_RE.search(prefix[-120:])
    return m.group(1) if m else None


def rates(items, t):
    tp = sum(1 for y, p in items if y == 1 and p >= t)
    fp = sum(1 for y, p in items if y == 0 and p >= t)
    fn = sum(1 for y, p in items if y == 1 and p < t)
    tn = sum(1 for y, p in items if y == 0 and p < t)
    return {"threshold": t, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "fpr": round(fp / (fp + tn), 4) if fp + tn else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", type=int, default=40)
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=90)
    args = ap.parse_args()
    t0 = time.time()
    os.makedirs(REPOS, exist_ok=True)
    if not os.path.isdir(CRED):
        sh(["git", "clone", "-q", "--depth", "1",
            "https://github.com/Samsung/CredData.git", CRED], timeout=300)
    with open(os.path.join(CRED, "snapshot.json")) as fh:
        snapshot = json.load(fh)
    rows = load_rows()
    by_meta = {crc_id(rid): (rid, url) for rid, url in snapshot.items()}
    ranked = sorted((m for m in rows if m in by_meta),
                    key=lambda m: -sum(r["GroundTruth"] == "T" for r in rows[m]))
    chosen = ranked[:args.repos]
    with ThreadPoolExecutor(args.jobs) as ex:
        dirs = list(ex.map(lambda m: fetch(by_meta[m][0], by_meta[m][1],
                                           args.timeout), chosen))
    with open(os.path.join(HERE, "model.json")) as fh:
        model = json.load(fh)

    with_key, no_key, scored_only, no_uuid = [], [], [], []
    by_cat = {}
    missing_files = skipped = 0
    ok_repos = 0
    for m, d in zip(chosen, dirs):
        if d is None:
            continue
        ok_repos += 1
        idx = file_index(d)
        lines_cache = {}
        for r in rows[m]:
            p = idx.get(r["FileID"])
            if p is None:
                missing_files += 1
                continue
            if p not in lines_cache:
                with open(p, "rb") as fh:
                    lines_cache[p] = fh.read().split(b"\n")
            lines = lines_cache[p]
            ln = int(r["LineStart"]) - 1
            if ln >= len(lines):
                skipped += 1
                continue
            line = lines[ln].rstrip(b"\r")
            vs, ve = int(r["ValueStart"]), int(r["ValueEnd"])
            if not (0 <= vs < ve <= len(line)):
                skipped += 1
                continue
            value = line[vs:ve]
            key = guess_key(line[:vs])
            y = 1 if r["GroundTruth"] == "T" else 0
            pk = F.score(model, key, value)
            pn = F.score(model, None, value)
            gate = F.should_score(value)
            # a value the pre-filter skips is never masked by the model
            with_key.append((y, pk if gate else 0.0))
            no_key.append((y, pn if gate else 0.0))
            if gate:
                scored_only.append((y, pk))
            if "UUID" not in (r["Category"] or ""):
                no_uuid.append((y, pk if gate else 0.0))
            c = by_cat.setdefault(r["Category"] or "?", [])
            c.append((y, pk if gate else 0.0))
            del value, line

    res = {
        "dataset": "Samsung CredData (labelled single-line values, T/F)",
        "partial": len(chosen) < len(ranked),
        "repos_requested": len(chosen), "repos_fetched": ok_repos,
        "repos_in_dataset": len(ranked),
        "values": len(with_key), "positives": sum(y for y, _ in with_key),
        "missing_files": missing_files, "skipped_rows": skipped,
        "model": model["model"],
        "note": "out-of-domain (source code, not network payloads); evaluation "
                "only; values never stored or trained on",
        "with_guessed_key": [rates(with_key, t) for t in (0.30, 0.50)],
        "value_only_no_key": [rates(no_key, t) for t in (0.30, 0.50)],
        "without_uuid_category": [rates(no_uuid, t) for t in (0.30, 0.50)],
        "prefilter_passed_only": [rates(scored_only, t) for t in (0.30, 0.50)],
        "by_category_at_0.50": {k: rates(v, 0.50) for k, v in sorted(by_cat.items())
                                if len(v) >= 30},
        "seconds": round(time.time() - t0, 1),
        "command": "tools/ml/eval_public.py --repos %d --jobs %d --timeout %d"
                   % (args.repos, args.jobs, args.timeout),
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as fh:
        json.dump(res, fh, indent=1)
        fh.write("\n")
    print(json.dumps({k: res[k] for k in ("partial", "repos_fetched", "values",
                                          "positives", "with_guessed_key",
                                          "value_only_no_key", "without_uuid_category",
                                          "seconds")}, indent=None))


if __name__ == "__main__":
    main()
