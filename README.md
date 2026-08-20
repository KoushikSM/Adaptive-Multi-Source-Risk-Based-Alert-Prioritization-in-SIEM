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

**Bin-level metrics (MS-RBA-LD on the 7,680 (entity, bin) cell grid):**

| Metric | Value |
|:-------|------:|
| Accuracy | 0.9983 |
| Precision | 0.9971 |
| Recall | 0.9659 |
| F1 | 0.9812 |

**Per-event comparison (matched-denominator scoring on all 296,297 log lines):**

| Method | Precision | Recall | F1 | Accuracy |
|:-------|----------:|-------:|---:|---------:|
| Sigma (rule baseline) | 0.976 | 0.410 | 0.577 | 0.8749 |
| SS-RBA (single-source RBA) | 0.898 | 0.146 | 0.251 | 0.8184 |
| MS-RBA-LD (proposed) | 0.982 | 0.409 | 0.578 | 0.8753 |

Every row satisfies the standard confusion-matrix identity
`AP = TP / Recall` with the same 61,777 attacker events, so precision
and recall share a single self-consistent true-positive count.

**Alert-fatigue reduction:** MS-RBA-LD reduces total alert volume from
44,143 to 341 across the four-day evaluation window — a 99.23 percent
reduction. Bin-level false positives drop to a single bin across the
whole scenario.

---

## Repository layout
