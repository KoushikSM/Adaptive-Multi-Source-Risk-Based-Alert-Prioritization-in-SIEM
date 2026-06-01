# Adaptive-Multi-Source-Risk-Based-Alert-Prioritization-in-SIEM
# Capstone Project Overview

## Project Title
**Adaptive Multi-Source Risk-Based Alert Prioritization for SIEM Systems**

---

## Project Summary

This project evaluates whether a smarter, self-adjusting approach to ranking security alerts can help cybersecurity teams detect real cyber-attacks faster while reducing false alarms.

Large organizations rely on **SIEM (Security Information and Event Management)** systems to monitor their networks and devices. SIEM platforms collect logs from multiple sources such as:

- Laptops
- Servers
- Firewalls
- Authentication systems
- DNS services
- VPN gateways

These systems generate alerts whenever suspicious activity is detected.

### Problem

A major challenge with SIEM is the extremely high number of alerts generated every day.

- Most alerts are **false positives**
- Analysts cannot review everything
- Genuine attacks may be missed
- Teams become overwhelmed

This issue is commonly known as **alert fatigue**.

### Project Goal

This project builds and tests a new alert scoring and ranking model so that the most critical security alerts automatically rise to the top.

Three approaches are evaluated on the same realistic dataset:

1. Traditional rule-based detection
2. Fixed-weight Risk-Based Alerting (RBA)
3. **Adaptive Multi-Source Risk-Based Alerting (proposed model)**

Performance is compared using recognized security metrics and statistical testing.

---

# Problem Statement

Organizations may receive **thousands of security alerts per day**, and most are harmless activities incorrectly flagged as suspicious.

Examples:

- Failed login attempts
- Unusual DNS requests
- Access pattern anomalies

Human analysts cannot manually verify all alerts.

As a result:

- Important incidents may be missed
- Response time increases
- Analyst fatigue worsens
- Security effectiveness decreases

Traditional rule-based systems are limited because:

- They use fixed thresholds
- They are rigid
- They trigger many false positives
- Attackers can bypass them by changing behavior slightly

A more adaptive and flexible model is needed.

---

# Existing Approaches

## 1. Traditional Rule-Based Detection

Standard SIEM detection using fixed conditions.

Example:

> Raise an alert if login fails 5 times within one minute.

### Advantages

- Easy to implement
- Fast

### Limitations

- High false positives
- Hard to maintain
- Easy to evade

---

## 2. Risk-Based Alerting (RBA)

Instead of alerting immediately:

- Each suspicious event receives a **risk score**
- Scores accumulate over time
- Alerts trigger only when a threshold is crossed

### Example

Single event → low score

Multiple suspicious events together → threshold reached → alert raised

### Advantages

- Reduces noise
- Better context awareness

### Limitation

Risk weights are **static**:

- manually assigned
- never updated
- cannot adapt to evolving threats

---

# Proposed Approach

## Adaptive Multi-Source Risk-Based Alerting

This project improves traditional RBA through three combined enhancements.

---

### 1. Adaptive Scoring

Instead of fixed scoring weights:

- Model learns from feedback
- Adjusts risk weights automatically
- Reduces:
  - false positives
  - missed detections

---

### 2. Multi-Source Correlation

Real attacks leave traces in several systems.

Examples:

- VPN logs
- DNS logs
- Web server logs
- Authentication logs

The model combines all related evidence into one view for each:

- user
- host
- device

instead of evaluating each source separately.

---

### 3. Learnable Risk Decay

Older suspicious activity gradually loses importance over time.

Benefits:

- Prevents old events from creating noise
- Still detects slow-moving attacks
- Decay rate is learned automatically

---

## Novel Contribution

Existing research often includes one or two of these ideas.

This project combines all three:

- Adaptive scoring
- Multi-source correlation
- Learnable temporal decay

and evaluates them directly against older approaches.

That combination forms the core contribution of this research.

---

# Research Question

**Can an adaptive, multi-source risk model improve the ranking of security alerts by detecting real attacks more reliably while producing fewer false alarms compared with traditional rule-based detection and fixed-weight Risk-Based Alerting?**

---

# Objectives

## 1. Build a fair comparison pipeline

Run all three approaches using exactly the same dataset.

## 2. Implement the adaptive model

Including:

- self-adjusting weights
- multi-source correlation
- learnable risk decay

## 3. Evaluate performance

Measure and compare using standard metrics and statistical testing.

---

# Hypotheses

### H1

Adaptive model produces fewer false alarms than fixed-weight RBA while maintaining attack detection.

### H2

Adaptive model provides a better detection-to-false-alarm balance than rule-based detection.

### H3

Combining multiple log sources performs better than using any single source alone.

### H4

Risk decay improves detection of slow, multi-stage attacks without harming fast attack detection.

---

# Dataset

## AIT Log Dataset v2.0 (AIT-LDS v2.0)

Published by:

**Austrian Institute of Technology (AIT)**

Release date:

**February 2022**

This dataset is widely used for cybersecurity detection research.

---

## Scenario Used

This project uses the:

**`russellmitchell`** scenario

Contains:

- Authentication logs
- Audit logs
- Web server logs
- DNS logs
- VPN logs
- Network intrusion logs
- System logs
- Monitoring logs

---

# Recorded Environment

A realistic company network simulated in a lab.

Timeline:

- **21 January 2022** → start
- **24 January 2022** → attack occurs
- **25 January 2022** → end

Network includes:

- Servers
- Security infrastructure
- File storage
- Employee workstations
- External attacker

---

# Attack Scenario

Attack sequence aligns with the **MITRE ATT&CK framework**.

Stages include:

## 1. Initial Access

Attacker connected via VPN.

## 2. Reconnaissance

Scanned network and website using tools such as:

- `nmap`

## 3. Web Exploitation

Uploaded hidden web shell.

## 4. Discovery

Explored system and accessed sensitive files.

## 5. Credential Access

Stole password hashes and cracked credentials.

Tool example:

- `John the Ripper`

## 6. Reverse Shell Access

Opened hidden remote connection.

## 7. Privilege Escalation

Escalated to root/admin privileges.

Accessed:

```bash
/etc/shadow
