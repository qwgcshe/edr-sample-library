#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""EDR 样本库批量入库工具（Python 3.9，仅标准库）。

用法示例：
  # 收集来的恶意文件批量入库（加密 zip 保存，密码 infected）
  python3 tools/ingest.py --source /tmp/download/batch01 --label malicious \
      --platform windows --family AgentTesla --category trojan \
      --source-name MalwareBazaar --batch 20261229_batch01 --encrypt

  # 白样本入库
  python3 tools/ingest.py --source /tmp/benign/win10 --label benign \
      --platform windows --source-name clean-win10 --batch 20261229_benign01

  # 合成行为样本入库
  python3 tools/ingest.py --source /tmp/synthetic/behavior --label malicious \
      --synthetic --harmless --rule-target behavior:lolbin_powershell_hidden \
      --expected-rule-ids behavior:lolbin_powershell_hidden \
      --source-name internal-generator --batch 20261229_syn01
"""
import argparse
import csv
import datetime
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "manifest.csv")
COLUMNS = [
    "sample_id", "sha256", "md5", "size_bytes", "file_name", "platform",
    "file_type", "label", "family", "category", "source", "license", "tags",
    "collected_at", "batch", "storage_path", "encrypted", "synthetic",
    "harmless", "rule_target", "expected_rule_ids", "notes",
]
PLAT_ABBR = {"windows": "win", "macos": "mac", "linux": "lin", "android": "and", "unknown": "unk"}
BASE_ABBR = {"malicious": "mal", "benign": "ben", "suspicious": "sus", "unknown": "sus"}
SCRIPT_EXT = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
              ".wsf", ".wsh", ".sh", ".bash", ".py", ".pl", ".rb", ".php",
              ".jsp", ".jspx", ".asp", ".aspx", ".hta", ".sct", ".lnk"}
DOC_EXT = {".doc", ".docm", ".docx", ".xls", ".xlsm", ".xlsx", ".ppt",
           ".pptm", ".pptx", ".rtf", ".pdf", ".odt"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".cab", ".tar", ".gz", ".bz2", ".xz",
               ".iso", ".jar", ".war"}
TELEMETRY_EXT = {".jsonl", ".evtx", ".pcap", ".pcapng", ".log", ".json"}


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def md5_of(path):
    h = hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_file_type(path):
    ext = os.path.splitext(path)[1].lower()
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError:
        head = b""
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    macho_magics = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}
    if head[:4] in macho_magics:
        return "macho"
    if ext in TELEMETRY_EXT:
        return "telemetry"
    if ext in SCRIPT_EXT:
        return "script"
    if ext in DOC_EXT:
        return "document"
    if ext == ".apk":
        return "apk"
    if ext in ARCHIVE_EXT:
        return "archive"
    try:
        out = subprocess.run(["file", "-b", path], capture_output=True, text=True,
                             timeout=10).stdout.lower()
    except Exception:
        out = ""
    if "pe32" in out or "ms-dos executable" in out:
        return "pe"
    if "elf" in out:
        return "elf"
    if "mach-o" in out:
        return "macho"
    if "android package" in out:
        return "apk"
    if "zip archive" in out or "rar archive" in out or "7-zip" in out:
        return "archive"
    if "text" in out or "script" in out:
        return "other"
    return "other"


def detect_platform(file_type, ext, given):
    if given and given != "auto":
        return given
    if file_type == "apk" or ext == ".apk":
        return "android"
    if file_type == "pe" or ext in {".exe", ".dll", ".sys", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js",
                                    ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx"}:
        return "windows"
    if file_type == "macho" or ext in {".dmg", ".pkg", ".app"}:
        return "macos"
    if file_type == "elf" or ext == ".sh":
        return "linux"
    if ext == ".evtx":
        return "windows"
    return "unknown"


def safe_name(name):
    name = os.path.basename(name)
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return (name or "sample")[:100]


def safe_dir(name):
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name or "").strip("._")
    return name[:60] or "_unknown"


def load_manifest():
    if not os.path.exists(MANIFEST):
        return []
    with open(MANIFEST, "r", encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def save_manifest(rows):
    tmp = MANIFEST + ".tmp"
    with open(tmp, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in COLUMNS})
    os.replace(tmp, MANIFEST)


def next_id(rows, prefix):
    pat = re.compile(r"^" + re.escape(prefix) + r"-(\d+)$")
    mx = 0
    for r in rows:
        m = pat.match(r.get("sample_id", ""))
        if m:
            mx = max(mx, int(m.group(1)))
    return mx + 1


def encrypt_zip(src, dst_zip):
    """使用系统 zip 创建带密码的 zip，密码固定 infected。"""
    tmp_zip = dst_zip + ".part"
    try:
        os.remove(tmp_zip)
    except FileNotFoundError:
        pass
    cmd = ["zip", "-j", "-q", "-P", "infected", tmp_zip, src]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        try:
            os.remove(tmp_zip)
        except OSError:
            pass
        raise RuntimeError("zip 加密失败: %s" % (proc.stderr.strip() or proc.stdout.strip()))
    os.replace(tmp_zip, dst_zip)


def iter_files(source):
    if os.path.isfile(source):
        yield source
        return
    for base, dirs, files in os.walk(source):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for name in sorted(files):
            if name.startswith("."):
                continue
            if name in {"manifest.csv", "README.md", "stats.txt", "LICENSE"}:
                continue
            p = os.path.join(base, name)
            if os.path.isfile(p) and not os.path.islink(p):
                yield p


def main():
    ap = argparse.ArgumentParser(description="EDR 样本库批量入库")
    ap.add_argument("--source", required=True, help="待入库文件或目录")
    ap.add_argument("--label", choices=["malicious", "benign", "suspicious", "unknown"],
                    default="unknown")
    ap.add_argument("--platform", choices=["auto", "windows", "macos", "linux", "android", "unknown"],
                    default="auto")
    ap.add_argument("--family", default="")
    ap.add_argument("--category", default="")
    ap.add_argument("--file-type", default="auto")
    ap.add_argument("--source-name", default="manual")
    ap.add_argument("--license", default="internal")
    ap.add_argument("--tags", default="")
    ap.add_argument("--batch", default=datetime.date.today().strftime("%Y%m%d_batch01"))
    ap.add_argument("--encrypt", action="store_true", help="用 zip(-P infected) 加密保存（恶意样本建议开启）")
    ap.add_argument("--synthetic", action="store_true")
    ap.add_argument("--harmless", action="store_true")
    ap.add_argument("--rule-target", default="")
    ap.add_argument("--expected-rule-ids", default="")
    ap.add_argument("--notes", default="")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    if not os.path.exists(args.source):
        print("ERROR: source 不存在: %s" % args.source, file=sys.stderr)
        return 2

    os.makedirs(ROOT, exist_ok=True)
    rows = load_manifest()
    seen = {r.get("sha256", "") for r in rows}
    pending = []
    skipped_dup = 0
    skipped_err = 0
    counters = {}

    for src in iter_files(args.source):
        try:
            digest = sha256_of(src)
        except OSError as exc:
            print("WARN 读取失败 %s: %s" % (src, exc), file=sys.stderr)
            skipped_err += 1
            continue
        if digest in seen:
            skipped_dup += 1
            continue
        seen.add(digest)
        ext = os.path.splitext(src)[1].lower()
        ftype = args.file_type if args.file_type != "auto" else detect_file_type(src)
        plat = detect_platform(ftype, ext, args.platform)
        label = args.label
        synthetic = bool(args.synthetic)
        base = "tel" if ftype == "telemetry" else BASE_ABBR.get(label, "sus")
        prefix = ("syn-" if synthetic else "") + base + "-" + PLAT_ABBR.get(plat, "unk")
        seq = counters.get(prefix, next_id(rows + pending, prefix))
        sample_id = "%s-%06d" % (prefix, seq)
        counters[prefix] = seq + 1

        if ftype == "telemetry":
            parts = ["synthetic", "telemetry"] if synthetic else ["telemetry"]
            parts += [plat, safe_dir(args.category or "general")]
        elif label == "malicious":
            parts = ["synthetic", "malware"] if synthetic else ["malware"]
            parts += [plat, ftype, safe_dir(args.family)]
        elif label == "benign":
            parts = ["synthetic", "benign"] if synthetic else ["benign"]
            parts += [plat, ftype, safe_dir(args.family or args.category or "general")]
        else:
            parts = ["quarantine", plat]

        fname = safe_name(os.path.basename(src))
        stored_name = "%s__%s" % (sample_id, fname)
        if args.encrypt and label in ("malicious", "suspicious", "unknown"):
            stored_name += ".zip"
            encrypted = "yes:infected"
        else:
            encrypted = "no"
        rel = os.path.join(*parts, stored_name)
        dst = os.path.join(ROOT, rel)
        row = {
            "sample_id": sample_id,
            "sha256": digest,
            "md5": md5_of(src),
            "size_bytes": str(os.path.getsize(src)),
            "file_name": os.path.basename(src),
            "platform": plat,
            "file_type": ftype,
            "label": label,
            "family": args.family,
            "category": args.category,
            "source": args.source_name,
            "license": args.license,
            "tags": args.tags,
            "collected_at": datetime.date.today().isoformat(),
            "batch": args.batch,
            "storage_path": rel.replace(os.sep, "/"),
            "encrypted": encrypted,
            "synthetic": "true" if synthetic else "false",
            "harmless": "true" if args.harmless else "false",
            "rule_target": args.rule_target,
            "expected_rule_ids": args.expected_rule_ids,
            "notes": args.notes,
        }
        pending.append(row)
        if not args.dry_run:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if encrypted != "no":
                encrypt_zip(src, dst)
            else:
                shutil.copy2(src, dst)
        print("INGEST %s -> %s [%s/%s/%s]" % (sample_id, rel, label, plat, ftype))

    if pending and not args.dry_run:
        rows.extend(pending)
        save_manifest(rows)
    print("完成: 入库 %d，跳过重复 %d，读取失败 %d，dry_run=%s" %
          (len(pending), skipped_dup, skipped_err, args.dry_run))
    return 0


if __name__ == "__main__":
    sys.exit(main())
