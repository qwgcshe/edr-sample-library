# EDR Sample Library Tooling

A small, dependency-light toolkit for building and maintaining a defensive
malware / attack-telemetry sample library.

The project focuses on **defensive research and detection engineering**:

- batch ingestion of real and synthetic samples
- SHA-256 deduplication and deterministic sample IDs
- encrypted storage for malicious files (`zip` with password)
- family / category / ATT&CK technique metadata
- JSONL telemetry normalization and chunking
- scheduled public-dataset ingestion (MalwareBazaar)
- manifest integrity checks and library statistics

No malware samples, API keys, or private datasets are included in this
repository. Only the ingestion, metadata, normalization and verification
tooling is published.

## Repository Layout

```text
.
├── README.md
├── LICENSE
├── docs/
│   ├── manifest-schema.md
│   ├── ingest-workflow.md
│   └── telemetry-normalization.md
└── tools/
    ├── ingest.py
    ├── ingest_files_bulk.py
    ├── ingest_real_telemetry_bulk.py
    ├── malwarebazaar_daily.py
    ├── stats.py
    └── verify.py
```

## Tools

| Tool | Purpose |
| --- | --- |
| `tools/ingest.py` | Ingest a file/directory into the library; detect platform/type; optionally encrypt malicious samples. |
| `tools/ingest_files_bulk.py` | Ingest file samples from a per-row JSONL manifest with family/category/tags metadata. |
| `tools/ingest_real_telemetry_bulk.py` | Ingest real telemetry samples (JSONL) under `telemetry/<platform>/<category>/`. |
| `tools/malwarebazaar_daily.py` | Scheduled incremental pull from MalwareBazaar using an `Auth-Key` header and encrypted ingestion. |
| `tools/stats.py` | Compute library statistics and write `reports/stats_latest.txt`. |
| `tools/verify.py` | Verify manifest storage paths, hashes, sizes and encrypted archives. |

## General Workflow

1. Collect samples in `incoming/` (never inside the sample root).
2. Run the appropriate ingestion tool.
3. Samples are deduplicated by SHA-256.
4. Malicious files are stored encrypted; passwords are recorded in the
   manifest (`encrypted=yes:infected`).
5. Telemetry events are normalized with `kind`, `type` and `event_type`
   fields, then chunked into JSONL samples.
6. Run `verify.py` and `stats.py` after each batch.
7. Export a batch report from `manifest.csv` by `batch` name.

## Example

```bash
# Malicious file batch with per-file family metadata
python3 tools/ingest_files_bulk.py \
  --manifest incoming/families/generation_manifest.jsonl \
  --batch 20261231_families01

# Real telemetry batch
python3 tools/ingest_real_telemetry_bulk.py \
  --manifest incoming/telemetry/generation_manifest.jsonl \
  --batch 20261231_telemetry01

# Integrity and statistics
python3 tools/verify.py
python3 tools/stats.py
```

## Scheduled MalwareBazaar Pull

`tools/malwarebazaar_daily.py` reads an abuse.ch `Auth-Key` from an
environment variable or restricted file:

```bash
export ABUSECH_AUTH_KEY="..."
python3 tools/malwarebazaar_daily.py --max 1200 --dry-run
```

The key is never printed. The script selects samples across a configurable
family list, avoids hashes already present in `manifest.csv`, downloads and
decrypts samples with `7za`, then encrypts and ingests them through
`ingest_files_bulk.py`.

Example cron entry:

```cron
30 8 * * * /usr/bin/python3 /path/to/tools/malwarebazaar_daily.py --max 1200 >> /path/to/reports/malwarebazaar_daily.log 2>&1
```

## Safety and Authorization

This toolkit is intended for authorized security research, detection
validation and controlled lab environments.

- Do not execute untrusted samples on production systems.
- Store malicious files encrypted.
- Respect the licenses and terms of any public dataset or API used.
- Do not commit malware samples, secrets or private infrastructure details.
