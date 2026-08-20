# Adaptive-Multi-Source-Risk-Based-Alert-Prioritization-in-SIEM
# Capstone Project Overview

## Project Title
**Adaptive Multi-Source Risk-Based Alert Prioritization for SIEM Systems**

---

## Project Summary

# Multi-Source RBA with Learnable Temporal Decay

Capstone project. Multi-source Risk-Based Alerting on the AIT-LDS v2.0
russellmitchell scenario, with a learnable temporal decay rate.

The idea: fuse evidence from five log sources (DNS, Apache, auth, VPN, audit)
into one per-entity risk score, and let the model learn how fast old evidence
should decay instead of setting the half-life by hand.

## Paths

| What | Where |
|---|---|
| Code | `D:\rba_project` |
| Raw dataset (read-only) | `D:\Dataset_capstone` |
| Parsed intermediate data | `D:\rba_project\data` |
| Results | `D:\rba_project\results` |

All dataset paths live in `src/utils/paths.py`. If the dataset ever moves,
change `DATASET_ROOT` and `PROJECT_ROOT` there and nothing else breaks.

## Layout
