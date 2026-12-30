import streamlit as st
import xml.etree.ElementTree as ET
import pandas as pd
import io

st.set_page_config(page_title="SOC Event Manager", page_icon="🛡️", layout="wide")
st.title("🛡️ SOC XML Event Manager")
st.caption("Analyze events by parsing the security logs — SOC training project")

uploaded = st.file_uploader("Upload the XML event log.", type=["xml"])

def parse_xml(raw_bytes):
    root = ET.fromstring(raw_bytes)
    rows = []
    for ev in root.findall("event"):
        rows.append({
            "timestamp": ev.findtext("timestamp", ""),
            "host": ev.findtext("host", ""),
            "event_id": ev.findtext("event_id", ""),
            "description": ev.findtext("description", ""),
            "severity": ev.findtext("severity", "Unknown"),
            "source_ip": ev.findtext("source_ip", ""),
        })
    return pd.DataFrame(rows)

if uploaded:
    try:
        df = parse_xml(uploaded.getvalue())
    except ET.ParseError as e:
        st.error(f"Invalid XML: {e}")
        st.stop()

    st.subheader("📋 Events")
    sev_color = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
    df["severity"] = df["severity"].apply(lambda s: f"{sev_color.get(s, '⚪')} {s}")
    st.dataframe(df, use_container_width=True)

    st.subheader("📊 Severity Breakdown")
    counts = df["severity"].value_counts()
    st.bar_chart(counts)

    critical = df[df["severity"].str.contains("Critical|High")]
    if not critical.empty:
        st.error(f"⚠️ {len(critical)} High/Critical events mile — triage karo!")
        with st.expander("High/Critical events detail"):
            st.dataframe(critical, use_container_width=True)

    # CSV export (SIEM me import ke liye)
    buf = io.StringIO()
    df.to_csv(buf, index=False)
    st.download_button("⬇️ Export CSV", buf.getvalue(), "events.csv", "text/csv")
else:
    # Demo data fallback
    with open("sample_events.xml", "rb") as f:
        df = parse_xml(f.read())
    st.info("Sample data is being displayed — upload your own logs to analyze real data.")
    st.dataframe(df, use_container_width=True)
