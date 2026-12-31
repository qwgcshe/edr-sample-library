#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""样本库统计：按标签/平台/类型/家族/批次统计并写入 reports/stats_latest.txt。"""
import collections
import csv
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "manifest.csv")


def main():
    if not os.path.exists(MANIFEST):
        print("manifest.csv 不存在: %s" % MANIFEST)
        return 0
    with open(MANIFEST, "r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    lines = []
    def add(s=""):
        lines.append(s)
        print(s)

    add("EDR 样本库统计（生成时间 %s）" % __import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    add("总样本数: %d" % len(rows))
    total_bytes = 0
    for r in rows:
        try:
            total_bytes += int(r.get("size_bytes") or 0)
        except ValueError:
            pass
    add("原始文件总大小: %.2f MB (%.2f GB)" % (total_bytes / 1024.0 / 1024.0, total_bytes / 1024.0 / 1024.0 / 1024.0))
    add("真实样本: %d，合成样本: %d" % (
        sum(1 for r in rows if r.get("synthetic") != "true"),
        sum(1 for r in rows if r.get("synthetic") == "true")))
    for title, col in [("标签 label", "label"), ("平台 platform", "platform"),
                       ("文件类型 file_type", "file_type"), ("家族 family", "family"),
                       ("来源 source", "source"), ("批次 batch", "batch")]:
        add()
        add("== %s ==" % title)
        cnt = collections.Counter((r.get(col) or "(空)") for r in rows)
        for k, v in cnt.most_common():
            add("  %-30s %d" % (k, v))
    out = os.path.join(ROOT, "reports", "stats_latest.txt")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n已写入 %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
