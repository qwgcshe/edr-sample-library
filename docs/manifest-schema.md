# Manifest Schema

The library index is a CSV file with a UTF-8 BOM header. Each row describes
one stored sample.

## Columns

| Column | Description |
| --- | --- |
| `sample_id` | Deterministic ID, e.g. `mal-win-000001`, `tel-win-000001` |
| `sha256` | SHA-256 of the stored sample content |
| `md5` | MD5 of the sample content |
| `size_bytes` | Original byte size |
| `file_name` | Original file name |
| `platform` | `windows`, `linux`, `macos`, `android`, `unknown` |
| `file_type` | `pe`, `elf`, `macho`, `apk`, `script`, `document`, `telemetry`, etc. |
| `label` | `malicious`, `benign`, `suspicious`, `unknown` |
| `family` | Malware family / campaign name |
| `category` | Sample category, e.g. `ransomware`, `rat`, `webshell`, `office_macro`, `attack_credential_access` |
| `source` | Dataset / collection source |
| `license` | Dataset license or internal |
| `tags` | Comma-separated tags, including ATT&CK IDs |
| `collected_at` | Ingestion date (`YYYY-MM-DD`) |
| `batch` | Batch name |
| `storage_path` | Relative path under the sample root |
| `encrypted` | `yes:infected` or `no` |
| `synthetic` | `true` for generated/synthetic samples, otherwise `false` |
| `harmless` | `true` when the sample is telemetry or safe synthetic input |
| `rule_target` | Optional rule target |
| `expected_rule_ids` | Optional expected detection rule IDs |
| `notes` | Source path, original format, conversion notes |

## Storage Layout

```text
malware/<platform>/<file_type>/<family>/<sample_id>__<file>.zip
benign/<platform>/<file_type>/<family-or-category>/<sample_id>__<file>
telemetry/<platform>/<category>/<sample_id>__<file>.jsonl
synthetic/malware/...
synthetic/telemetry/...
```

## Verification Filter

Useful manifest filters:

- Real malicious files:
  `label=malicious AND synthetic=false AND file_type!=telemetry`
- Real attack telemetry:
  `file_type=telemetry AND label=malicious AND synthetic=false`
- Synthetic samples:
  `synthetic=true`
