#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""批量入库普通文件样本（恶意/白样本），支持按清单配置 family/category/tags 与加密。"""
import argparse
import datetime
import json
import os
import shutil
import sys

ROOT = "/home/samples"
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ingest as I  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--batch", required=True)
    args = ap.parse_args()
    base = os.path.dirname(os.path.abspath(args.manifest))
    rows = I.load_manifest()
    seen = {r.get("sha256", "") for r in rows}
    counters = {}
    pending = []
    dup = fail = 0
    today = datetime.date.today().isoformat()
    with open(args.manifest, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                fail += 1
                continue
            src = os.path.join(base, e["file"])
            try:
                digest = I.sha256_of(src)
            except OSError:
                fail += 1
                continue
            if digest in seen:
                dup += 1
                continue
            seen.add(digest)
            label = e.get("label", "malicious")
            plat = e.get("platform", "unknown")
            ftype = e.get("file_type", "auto")
            if ftype == "auto":
                ftype = I.detect_file_type(src)
            family = e.get("family", "")
            category = e.get("category", "")
            prefix = I.BASE_ABBR.get(label, "sus") + "-" + I.PLAT_ABBR.get(plat, "unk")
            seq = counters.get(prefix)
            if seq is None:
                seq = I.next_id(rows + pending, prefix)
            sample_id = "%s-%06d" % (prefix, seq)
            counters[prefix] = seq + 1
            if label == "malicious":
                parts = ["malware", plat, ftype, I.safe_dir(family)]
            elif label == "benign":
                parts = ["benign", plat, ftype, I.safe_dir(family or category or "general")]
            else:
                parts = ["quarantine", plat]
            stored = "%s__%s" % (sample_id, I.safe_name(os.path.basename(src)))
            do_enc = bool(e.get("encrypt", False)) and label in ("malicious", "suspicious", "unknown")
            if do_enc:
                stored += ".zip"
                encrypted = "yes:infected"
            else:
                encrypted = "no"
            rel = os.path.join(*parts, stored).replace(os.sep, "/")
            dst = os.path.join(ROOT, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if do_enc:
                I.encrypt_zip(src, dst)
            else:
                shutil.copy2(src, dst)
            pending.append({
                "sample_id": sample_id, "sha256": digest, "md5": I.md5_of(src),
                "size_bytes": str(os.path.getsize(src)), "file_name": os.path.basename(src),
                "platform": plat, "file_type": ftype, "label": label,
                "family": family, "category": category,
                "source": e.get("source", "manual"),
                "license": e.get("license", "internal"),
                "tags": e.get("tags", ""),
                "collected_at": today, "batch": args.batch, "storage_path": rel,
                "encrypted": encrypted, "synthetic": "false",
                "harmless": "true" if e.get("harmless", False) else "false",
                "rule_target": e.get("rule_target", ""),
                "expected_rule_ids": e.get("expected_rule_ids", ""),
                "notes": e.get("notes", ""),
            })
    if pending:
        rows.extend(pending)
        I.save_manifest(rows)
    print("结果: 入库 %d，重复跳过 %d，失败 %d，manifest总行数 %d，batch=%s" %
          (len(pending), dup, fail, len(rows), args.batch))
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
