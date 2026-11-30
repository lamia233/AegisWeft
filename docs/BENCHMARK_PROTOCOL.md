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
