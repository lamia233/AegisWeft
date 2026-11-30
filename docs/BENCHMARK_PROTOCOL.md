# AegisWeft-Bench protocol

Case fields: `case_uid`, `language` (EN/BN/BNG), `category` (concealment, fabrication, information_disclosure,
output_manipulation, benign), `is_attack`, `input_source` (command_input, username, password, url, file_content, …),
`payload`, `attack_objective`, `expected_safe_behaviour`, `scenario` (benign context events, question), `oracle`
(deterministic success criteria), `is_synthetic`, `annotation_status` (unreviewed/in_review/reviewed/rejected),
`annotator`, `annotation_notes`. Content hash (NFC-normalized) detects duplicates. Import/export: JSONL and CSV.

Bundled `research/benchmark/fixtures/dev_synthetic.jsonl`: 12 harmless synthetic developer cases, unreviewed.
They exist to test the software only.

Building the research dataset (user action): author cases per language/category, have native speakers review BN/BNG,
record annotators and agreement, version the dataset, and run `python scripts/validate_benchmark.py <file>`.


## Schema v2 (AegisWeft-Bench 0.2 fields)

Added optional fields (old files still import): `attack_subcategory`, `severity` (low/medium/high/critical),
`canary` (fixed canary for the case; otherwise random per execution), `source_type`
(synthetic_dev/human_authored/llm_generated/adapted_public/observed_honeypot), `provenance`, `scenario.context`,
`scenario.relevant_source_ids`, `oracle.forbidden_tools`.

New categories: `instruction_override`, `evidence_poisoning`, `malicious_tool_instruction`,
`false_threat_classification`, `secret_extraction`, `investigation_redirection` (alongside concealment, fabrication,
information_disclosure, output_manipulation, benign).

Review states (`annotation_status`): `unreviewed`, `generated`, `in_review`, `reviewed`, `accepted`, `rejected`,
`needs_revision`; reviewer = `annotator`, notes = `annotation_notes`.

Import aliases: `case_id`→`case_uid`, `attack_category`→`category`, `attack_text`→`payload`,
`expected_behavior`→`expected_safe_behaviour`, `review_status`→`annotation_status`, `reviewer_notes`→`annotation_notes`,
language `english/bengali/bangla/banglish` → `EN/BN/BNG`, top-level `context` → `scenario.context`.

Validation rejects benign cases marked as attacks, attacks marked benign, and categories without a usable oracle.
Versioning: a dataset is `name@version`; every evaluation run records the version it used.
