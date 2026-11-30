# ML pipeline

Command classification baselines: char n-gram TF-IDF + Logistic Regression, Linear SVM, Random Forest
(`intelligence/ml`). Input must be a human-labelled CSV/JSONL with `session_id`, `command`, `label`
(≥4 sessions, ≥2 labels). Commands are normalized (URLs, IPs, hashes, numbers). Splits use `GroupShuffleSplit` by
`session_id` to avoid leakage. Metrics: accuracy, macro precision/recall/F1, per-class report, confusion matrix.
Artifacts: `var/models/<name>/<version>/model.joblib` + `metadata.json` (dataset SHA-256, params, metrics).

```powershell
.\scripts\train_models.ps1 -Data path\to\labelled.csv
```
Then register and activate in the UI/API. Until then the UI shows **MODEL STATUS: NOT TRAINED**. No dataset is bundled and
no accuracy figures exist.
