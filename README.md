# Multi-Source RBA with Learnable Temporal Decay

Capstone implementation. Multi-source Risk-Based Alerting on the AIT-LDS v2.0
russellmitchell scenario, with a learnable temporal decay rate.

## Paths

| What | Where |
|---|---|
| Code | `C:\Users\koushik\Downloads\rba_project` |
| Raw dataset | `D:\Dataset_capstone` (read-only) |
| Parsed/intermediate data | `C:\Users\koushik\Downloads\rba_project\data` |
| Results | `C:\Users\koushik\Downloads\rba_project\results` |

All dataset paths are centralized in `src/utils/paths.py` — change them there if the dataset ever moves.

## Layout

```
rba_project/
├── src/
│   ├── parsers/    # one parser per log source (dnsmasq, openvpn, apache, auth, audit)
│   ├── models/     # arm1_sigma, arm2_single_source_rba, arm3_multi_source_rba
│   ├── eval/       # metrics, calibration, statistical tests
│   └── utils/      # paths, timestamps, label loader
├── data/
│   ├── parsed/     # parsed events as parquet per source
│   └── labels/     # joined ground-truth labels
├── results/        # experiment outputs (csv, plots)
├── notebooks/      # exploration notebooks
├── configs/        # experiment configs (yaml)
└── requirements.txt
```

## Setup

```
cd C:\Users\koushik\Downloads\rba_project
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Run order

1. `python -m src.parsers.run_all`  — parse every source into `data/parsed/*.parquet`
2. `python -m src.utils.load_labels` — join labels onto parsed events
3. `python -m src.models.arm1_sigma`
4. `python -m src.models.arm2_single_source_rba`
5. `python -m src.models.arm3_multi_source_rba`
6. `python -m src.eval.compare_arms`

## Dataset notes

- Scenario: russellmitchell, Jan 21–25, 2022 (4 days)
- Five log sources fused: DNS (dnsmasq), Apache web, auth, audit, VPN (openvpn)
- Label files in `D:\Dataset_capstone\labels\` are JSONL, sparse
  (only attacker-labelled lines appear, keyed by 1-based line number)
- The `rules/` folder in the dataset is **not** Sigma rules — it is the
  Elasticsearch sequence rules that were used to generate the labels.
  Do not use them for Arm 1 (would leak the answer key).
