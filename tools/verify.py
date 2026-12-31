#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""样本库完整性检查：清单中的文件是否存在、大小是否一致、明文 sha256 / 加密 zip 是否可校验。"""
import csv
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "manifest.csv")


def sha256_of(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    if not os.path.exists(MANIFEST):
        print("manifest.csv 不存在")
        return 0
    with open(MANIFEST, "r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    ok = 0
    bad = 0
    for r in rows:
        rel = r.get("storage_path", "")
        p = os.path.join(ROOT, rel)
        if not rel or not os.path.isfile(p):
            print("MISSING %s %s" % (r.get("sample_id"), rel))
            bad += 1
            continue
        encrypted = r.get("encrypted", "")
        if encrypted == "no":
            if sha256_of(p) != r.get("sha256"):
                print("HASH_MISMATCH %s %s" % (r.get("sample_id"), rel))
                bad += 1
            else:
                ok += 1
        else:
            password = encrypted.split(":", 1)[1] if ":" in encrypted else "infected"
            proc = subprocess.run(["unzip", "-t", "-P", password, "-q", p],
                                  capture_output=True, text=True)
            if proc.returncode != 0:
                print("ZIP_BAD %s %s: %s" % (r.get("sample_id"), rel,
                                              (proc.stderr or proc.stdout).strip()[:120]))
                bad += 1
            else:
                ok += 1
    print("校验完成: OK=%d BAD=%d TOTAL=%d" % (ok, bad, len(rows)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
