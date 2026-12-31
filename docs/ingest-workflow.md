# Ingest Workflow

## 1. File Samples

For a single directory with uniform metadata:

```bash
python3 tools/ingest.py \
  --source incoming/malware_batch \
  --label malicious \
  --platform windows \
  --family AgentTesla \
  --category infostealer \
  --source-name malwarebazaar \
  --batch 20261231_batch01 \
  --encrypt
```

For mixed batches, generate a JSONL manifest and use
`ingest_files_bulk.py`:

```json
{
  "file": "files/abc123/sample.exe",
  "label": "malicious",
  "platform": "windows",
  "family": "AgentTesla",
  "category": "infostealer",
  "source": "malwarebazaar",
  "license": "abuse.ch-community-api",
  "tags": "real,malicious,malwarebazaar,family:agenttesla",
  "file_type": "pe",
  "encrypt": true,
  "harmless": false,
  "notes": "sha256=..."
}
```

Run:

```bash
python3 tools/ingest_files_bulk.py \
  --manifest incoming/batch/generation_manifest.jsonl \
  --batch 20261231_batch01
```

## 2. Real Telemetry

Real telemetry rows should point to `.jsonl` files containing one normalized
event per line. Example manifest row:

```json
{
  "file": "telemetry/otrf/windows/T1059/part_0001.jsonl",
  "label": "malicious",
  "platform": "windows",
  "family": "OTRFSecurityDatasets",
  "category": "attack_execution",
  "source": "otrf-security-datasets",
  "license": "MIT",
  "tags": "real,attack,telemetry,T1059.001",
  "harmless": true
}
```

Run:

```bash
python3 tools/ingest_real_telemetry_bulk.py \
  --manifest incoming/telemetry/generation_manifest.jsonl \
  --batch 20261231_telemetry01
```

## 3. Scheduled MalwareBazaar Pull

1. Obtain an abuse.ch Auth-Key from `https://auth.abuse.ch/`.
2. Store it outside the repository, e.g. `/home/samples/_secrets/abusech_auth_key.txt`
   with mode `600`, or set `ABUSECH_AUTH_KEY` in the environment.
3. Test selection without downloading:

```bash
python3 tools/malwarebazaar_daily.py --max 50 --dry-run
```

4. Run a small batch:

```bash
python3 tools/malwarebazaar_daily.py --max 100 --batch 20261231_daily_test
```

5. Install with cron once stable.

The script enforces:

- hash deduplication against `manifest.csv`
- per-day sample cap
- 429/5xx retry/backoff
- encrypted storage through `ingest_files_bulk.py`
- automatic batch report generation
- temporary file cleanup
- file lock against overlapping runs

## 4. Verification

After every batch run:

```bash
python3 tools/verify.py
python3 tools/stats.py
```

`verify.py` checks:

- every `storage_path` exists
- SHA-256 and byte size match the manifest
- encrypted archives pass `unzip -t` with the recorded password

## 5. Publishing Safety

When publishing tooling or derived reports:

- never publish actual malware samples
- never publish API keys, tokens, internal IPs or personal data
- sanitize repository paths and internal hostnames
- verify dataset license terms before redistribution
