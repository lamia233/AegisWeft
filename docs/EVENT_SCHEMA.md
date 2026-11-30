# Event schema

Input: Cowrie JSON lines (`eventid`, `timestamp`, `session`, `src_ip`, …). Supported eventids map to normalized types:
session_connect, client_version, client_kex, login_success, login_failed, command_input, command_failed,
file_download, file_upload, session_closed, and others preserved as `other`.

Normalized event (`honeypot/schemas/cowrie.py::NormalizedEvent`): `event_type`, `source_eventid`, `occurred_at` (UTC),
`session_ref`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `username`, `password`, `command`, `url`, `sha256`,
`message`, `raw` (original record), `fingerprint`, `is_synthetic`, `provenance`.

Provenance example:
```json
{"source": "cowrie", "source_eventid": "cowrie.command.input", "ingested_via": "api", "normalizer": "cowrie-normalizer/1",
 "trust_level": "untrusted", "fields": {"input": {"origin": "attacker", "trust": "untrusted"}}}
```
Fingerprint = SHA-256 over sensor key + canonical JSON of the raw record. Records with `"aegis_synthetic": true` are
flagged synthetic.
