# TANGEDCO OT/ICS Cybersecurity SOC Lab

**A full-stack SOC lab for a critical power utility — ICS anomaly detection, custom SIEM rules, and incident response, modeled on TANGEDCO (Tamil Nadu Generation and Distribution Corporation).**

Two integrated parts: a Python anomaly-detection engine that finds cyberattack-induced anomalies in a full year of grid telemetry, and a deployable Wazuh + TheHive + MISP SOC stack with 20 custom ICS detection rules.

---

## Repository structure

```
tangedco-ot-security/
├── anomaly-detection/
│   ├── src/                    # Python detection engine + SOC integration scripts
│   ├── data/                   # Grid dataset (8,760 hourly observations)
│   └── output/                 # Detection results, charts, reports
├── wazuh/
│   ├── rules/tangedco_ics_rules.xml     # 20 custom Wazuh detection rules
│   └── decoders/tangedco_decoder.xml    # Custom log decoder
├── docs/
│   ├── SETUP_SOC_LAB.md        # Full SOC stack deployment guide
│   └── TANGEDCO_Cybersecurity_Risk_Assessment.docx
├── docker-compose.yml          # Full SOC stack deployment
└── README.md
```

---

## Part 1 — ICS anomaly detection engine

Detects cyberattack-induced anomalies in electricity-grid time-series data using a layered approach — each detector catches what the others miss:

| Method | Description | Detections |
|---|---|---|
| Z-Score | Rolling 24h window, 3-sigma threshold | 2 |
| IQR | Per-hour conditioned fences | 19 |
| Isolation Forest | Multi-feature ML (demand + frequency + power factor + time) | 166 |
| OT rule engine | 6 ICS-specific rules mapped to MITRE ATT&CK for ICS | 607 |

**Results over 8,760 hours (365 days):** 36 of 40 attack hours detected — **90% recall**. High recall is intentional for ICS: missing a real attack on a power grid costs far more than triaging a false alarm. Severity breakdown: 17 Critical, 764 High, 13 Medium.

### Five simulated attack scenarios

| Scenario | ATT&CK ICS technique | Effect in the data |
|---|---|---|
| Ransomware + SCADA blackout | T0816, T0882 | Data dropout for 8 hours |
| Demand manipulation | T0855 | 55% demand drop then 65% spike |
| Sensor spoofing / MITM | T0856, T0830 | Readings freeze at an exact static value |
| Off-hours privileged access | T0859 | Precise 420 MW change at 03:00 |
| Loss of view (SCADA wiper) | T0813 | All readings go to 0 while the grid still runs |

### Run the detection engine

```bash
pip install -r requirements.txt
python anomaly-detection/src/generate_data.py
python anomaly-detection/src/main.py
python anomaly-detection/src/feed_alerts.py --historical --local
python anomaly-detection/src/thehive_cases.py --dry-run
python anomaly-detection/src/misp_feeds.py --report
```

### Output charts

![Full year timeline](anomaly-detection/output/plot1_full_timeline.png)
![Attack scenario zooms](anomaly-detection/output/plot2_attack_zooms.png)
![Detector comparison](anomaly-detection/output/plot3_detector_comparison.png)
![ATT&CK ICS coverage matrix](anomaly-detection/output/plot4_attack_matrix.png)

---

## Part 2 — Full SOC stack (Wazuh + TheHive + MISP)

| Tool | Version | Purpose |
|---|---|---|
| Wazuh | 4.7.0 | SIEM with custom ICS detection rules |
| TheHive | 5.2 | Incident management and IR playbooks |
| MISP | Latest | Threat intelligence and IOC management |
| OpenSearch | 2.8 | Indexing and search |

### Custom Wazuh rules

20 rules (ID range 100100–100171) covering: SCADA data dropout (T0813, T0816) · unauthorized IEC 104/DNP3 commands (T0855) · ransomware indicators — VSS deletion, LSASS dump (T1486, T1490) · off-hours SCADA access (T0859) · IT-to-OT lateral movement (T0886) · internet-to-ICS boundary violations (T0866) · composite kill-chain correlations (rules 100170–100171).

### Deploy

```bash
docker-compose up -d
```

| Service | URL |
|---|---|
| Wazuh Dashboard | https://localhost:443 |
| TheHive | http://localhost:9000 |
| MISP | http://localhost:8080 |

Full deployment walkthrough: [docs/SETUP_SOC_LAB.md](docs/SETUP_SOC_LAB.md)

---

## Threat actor profiles (MISP)

| Actor | Relevance to TANGEDCO | Key techniques |
|---|---|---|
| Sandworm Team | HIGH — Industroyer2 targets IEC 104, the same protocol as TANGEDCO's EMS | T0855, T0813, T0816 |
| Volt Typhoon | HIGH — documented Indian power grid intrusions, 2021–2022 | T0859, T0866 |
| TEMP.Veles | MEDIUM — TRITON targets SIS at thermal plants | T0856, T0830, T0839 |
| Dragonfly | MEDIUM — ICS reconnaissance TTPs | T0886, T0859 |

## Frameworks and standards

| Standard | Application |
|---|---|
| ISO/IEC 27001:2022 | Risk assessment structure, Annex A control mapping |
| IEC 62443 | OT zone/conduit model, Security Level definitions |
| MITRE ATT&CK for ICS | Technique mapping for all anomaly types |
| NIST SP 800-82 Rev. 3 | OT security guidance |
| CEA Cyber Security Guidelines (2023) | India power-sector compliance context |

## Data source

Base load profile derived from real historical data: [Kaggle — Tamil Nadu Electricity Board Hourly Readings](https://www.kaggle.com/datasets/pythonafroz/tamilnadu-electricity-board-hourly-readings), with attack effects injected synthetically.

## Related

[TANGEDCO OT/ICS Threat Detection SIEM](https://github.com/Ashwatha4502/tangedco-ot-ics-siem) — a focused companion lab covering the Wazuh ingestion-to-dashboard pipeline in depth.

---

**Ashwatha Narayan Raman** · MS Cybersecurity, Northeastern University
[LinkedIn](https://linkedin.com/in/ashwathanarayan) · raman.as@northeastern.edu

*TANGEDCO serves roughly 30 million consumers — the compliance context (CEA 2023 guidelines) and threat model (Sandworm, Volt Typhoon) reflect that criticality.*
