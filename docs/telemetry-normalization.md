# Telemetry Normalization

To make heterogeneous public telemetry usable by detections and replay
pipelines, normalized events keep original fields and add a small common
schema.

## Common Fields

| Field | Meaning |
| --- | --- |
| `kind` | High-level event domain: `process`, `file`, `registry`, `network`, `dns`, `image`, `powershell`, `logon`, `kerberos`, `cloud`, `wmi`, `service`, `audit`, `other` |
| `type` | Specific event action, e.g. `process_create`, `file_create`, `registry_set`, `network_connect`, `dns_query`, `image_load`, `remote_thread`, `process_access`, `smtp_session` |
| `event_type` | Detection-facing event class, e.g. `proc_create`, `file_create`, `file_modify`, `file_audit`, `reg_set_value`, `reg_delete_key`, `net_connect_audit`, `image_load`, `dns_query`, `powershell_script_block`, `winlog` |

## Alias Fields

Aliases allow the same detection logic to work across Splunk, OTRF,
Sysmon, Windows Event Log and cloud formats:

- `imagePath`, `parentImagePath`, `commandLine`, `parentCommandLine`
- `path`, `targetFilename`, `keyPath`, `targetObject`
- `userName`, `hostname`
- `sourceIp`, `destinationIp`, `destinationPort`, `sourcePort`
- `processId`, `parentProcessId`, `hashes`
- `queryName`, `pipeName`, `serviceName`, `taskName`
- `message`

Original source fields are preserved. Aliases are only added when missing.

## Event Type Mapping Examples

| Source / ID | Normalized type | `event_type` |
| --- | --- | --- |
| Sysmon 1 | `process_create` | `proc_create` |
| Sysmon 3 | `network_connect` | `net_connect_audit` |
| Sysmon 7 | `image_load` | `image_load` |
| Sysmon 10 | `process_access` | `process_access` |
| Sysmon 11 | `file_create` | `file_create` |
| Sysmon 13 | `registry_set` | `reg_set_value` |
| Sysmon 22 | `dns_query` | `dns_query` |
| Security 4688 | `process_create` | `proc_create` |
| PowerShell 4104 | `script_block` | `powershell_script_block` |
| Zeek dns | `dns_query` | `dns_query` |
| Zeek ssl | `encrypted_session` | `net_connect_audit` |
| Zeek smtp | `smtp_session` | `mail_protocol` |
| Linux auditd SYSCALL | `audit_syscall` | `proc_create` / `syscall` |
| Linux auditd EXECVE | `audit_execve` | `proc_create` |
| AWS CloudTrail | `cloud_api_call` | `cloudtrail` |
| OCSF 1007 activity 1 | `process_create` | `proc_create` |

## Chunking

Telemetry is chunked into JSONL samples (typically 50 events per file) to
keep individual samples small, reviewable and reproducible in regression
pipelines.
