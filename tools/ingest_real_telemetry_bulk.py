#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""批量入库真实遥测样本（JSONL），路径 telemetry/<platform>/<category>/。

读取 generation_manifest.jsonl，每行字段：
  file, label, platform, family, category, source, license, tags,
  harmless, rule_target, expected_rule_ids, notes
"""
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
            category = e.get("category", "general")
            base_abbr = I.BASE_ABBR.get(label, "sus")
            prefix = "tel-" + I.PLAT_ABBR.get(plat, "unk")
            seq = counters.get(prefix)
            if seq is None:
                seq = I.next_id(rows + pending, prefix)
            sample_id = "%s-%06d" % (prefix, seq)
            counters[prefix] = seq + 1
            stored = "%s__%s" % (sample_id, I.safe_name(os.path.basename(src)))
            rel = os.path.join("telemetry", plat, I.safe_dir(category), stored).replace(os.sep, "/")
            dst = os.path.join(ROOT, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            pending.append({
                "sample_id": sample_id, "sha256": digest, "md5": I.md5_of(src),
                "size_bytes": str(os.path.getsize(src)), "file_name": os.path.basename(src),
                "platform": plat, "file_type": "telemetry", "label": label,
                "family": e.get("family", ""), "category": category,
                "source": e.get("source", "public-dataset"),
                "license": e.get("license", "public-dataset"),
                "tags": e.get("tags", ""),
                "collected_at": today, "batch": args.batch, "storage_path": rel,
                "encrypted": "no",
                "synthetic": "true" if e.get("synthetic", False) else "false",
                "harmless": "true" if e.get("harmless", True) else "false",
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
