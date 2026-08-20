# Multi-Source Risk-Based Alert Prioritization with Learnable Temporal Decay in SIEM Environments

MSc capstone project, University of Galway.

This repository contains the full implementation and evaluation code for
**MS-RBA-LD**, a multi-source Risk-Based Alerting model with a learnable
temporal decay parameter. Evaluated on the AIT Log Data Set version 2.0
(russellmitchell scenario), MS-RBA-LD reduces alert volume by 99.23 percent
against a rule-based baseline while maintaining bin-level precision of 0.9971
and bin-level recall of 0.9659.

---

## The problem

Security Operations Centres are overwhelmed by SIEM alerts. Rule-based
detection fires on any log line matching a fixed pattern, and most of
what it flags is benign traffic. Studies report that up to 99 percent of
alerts reaching an analyst are false positives, and real incidents get
missed in the noise. This is the **alert-fatigue problem**.

Risk-Based Alerting (RBA) is the industry response: score each suspicious
event, accumulate the scores per user or host with exponential decay,
and only alert when the running total crosses a threshold. Two design
limits are consistently reported in the literature:

1. **Scoring is per-source.** Evidence from a mild DNS anomaly and a mild
   authentication anomaly on the same user never combine, even though
   real attacks tend to leave traces across several sources at once.
2. **The decay rate is hand-tuned.** A 24-hour half-life is the industry
   default, but attacks in different environments unfold on different
   time scales. A short decay throws away slow attacks; a long decay
   keeps stale evidence around.

MS-RBA-LD fixes both. It fuses evidence across all five log sources into
one per-entity risk score with **learned per-source weights**, and treats
the exponential decay rate as a **parameter learned jointly with those
weights** from labelled data.

---

## Headline results

Four evaluation entries are reported below. Sigma, SS-RBA and MS-RBA-LD (per-event) are the fair three-way comparison — same 296,297 log lines, same 61,777 attacker events, matched-denominator scoring. MS-RBA-LD (bin-level) is the same model at its native (entity, bin) granularity, added to expose the model's true operating point.

| Method | Granularity | Alerts (4 days) | /day | Precision | Recall | F1 | Accuracy |
|---|---|---:|---:|---:|---:|---:|---:|
| Sigma (rule baseline) | per-event | 44,143 | 11,036 | 0.976 | 0.410 | 0.577 | 0.8749 |
| SS-RBA (single-source RBA) | per-event | 9,959 | 2,490 | 0.898 | 0.146 | 0.251 | 0.8184 |
| MS-RBA-LD (proposed, per-event) | per-event | 720 | 180 | 0.982 | 0.409 | 0.578 | 0.8753 |
| **MS-RBA-LD (proposed, bin-level)** | (entity, bin) cell | **341** | **85** | **0.9971** | **0.9659** | **0.9812** | **0.9983** |

**Note on granularities.** The first three rows are directly comparable to each other — same prediction unit (log line), same ground truth (296,297 lines, 61,777 attacker events), matched-denominator TP/FP/FN definition. The fourth row (bin-level) uses a different prediction unit — the (entity, bin) cell on a 7,680-cell grid with 352 attacker bins — and is therefore **not** directly comparable to the per-event rows. It is reported to show MS-RBA-LD's native performance, which is the operating point actually deployed by the two-signal alerting rule.

Every per-event row satisfies the standard confusion-matrix identity AP = TP / Recall with the same 61,777 attacker events, so precision and recall share a single self-consistent true-positive count.

**Alert-fatigue reduction.** MS-RBA-LD reduces total alert volume from 44,143 to 341 across the four-day evaluation window — a **99.23 percent reduction** relative to the Sigma baseline. Bin-level false positives drop to a single bin across the whole scenario (FP = 1 out of 7,328 benign bins).
