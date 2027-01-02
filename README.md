# 🛡️ SOC Event Manager

A Streamlit app that parses XML event logs and performs SOC-style analysis —
a training project covering log triage, severity analysis, and event correlation.

## 🔍 Features
- **XML log parsing** — upload your own `<events><event>` XML logs
- **Severity dashboard** — color-coded events + bar chart breakdown
- **Auto-triage** — highlights High/Critical events automatically
- **Correlation rule** — detects "3+ failed logons (4625) followed by process execution (4688)" from the same IP (brute-force → execution chain)
- **CSV export** — export filtered results

## 🧠 SOC Concepts Covered
- Windows Event IDs: 4624 (logon), 4625 (failed logon), 4688 (process creation)
- Alert triage & severity classification
- Basic event correlation (Tier-2 style analysis)

## 🚀 Run Locally
```bash
pip install -r requirements.txt
streamlit run app.py
