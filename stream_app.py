import json
import os
from datetime import datetime, date

import pandas as pd
import streamlit as st

DATA_FILE = "events.json"

st.set_page_config(page_title="SOC Event Manager", page_icon="🛡️", layout="wide")


# ---------------- Data helpers ----------------
def load_events():
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return []
    return []


def save_events(events):
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(events, f, indent=2, ensure_ascii=False)


# ---------------- Init ----------------
if "events" not in st.session_state:
    st.session_state.events = load_events()


# ---------------- UI ----------------
st.title("🛡️ SOC Event Manager")
st.caption("Security events track karne ke liye simple manager")

tab1, tab2, tab3 = st.tabs(["➕ Add Event", "📋 Events", "📊 Stats"])

with tab1:
    with st.form("add_event", clear_on_submit=True):
        col1, col2 = st.columns(2)
        with col1:
            title = st.text_input("Event Title *")
            severity = st.selectbox("Severity", ["Low", "Medium", "High", "Critical"])
            status = st.selectbox("Status", ["Open", "Investigating", "Resolved"])
        with col2:
            event_date = st.date_input("Date", value=date.today())
            source_ip = st.text_input("Source IP")
            assigned = st.text_input("Assigned To")
        description = st.text_area("Description")
        submitted = st.form_submit_button("Add Event", type="primary")

        if submitted:
            if not title.strip():
                st.error("Title required hai.")
            else:
                st.session_state.events.append(
                    {
                        "id": len(st.session_state.events) + 1,
                        "title": title.strip(),
                        "severity": severity,
                        "status": status,
                        "date": str(event_date),
                        "source_ip": source_ip.strip(),
                        "assigned": assigned.strip(),
                        "description": description.strip(),
                        "created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    }
                )
                save_events(st.session_state.events)
                st.success("Event add ho gaya!")

with tab2:
    if not st.session_state.events:
        st.info("Koi event nahi hai. Pehla event add karo.")
    else:
        df = pd.DataFrame(st.session_state.events)
        # Filters
        col1, col2 = st.columns(2)
        with col1:
            f_sev = st.multiselect("Severity filter", ["Low", "Medium", "High", "Critical"])
        with col2:
            f_status = st.multiselect("Status filter", ["Open", "Investigating", "Resolved"])
        if f_sev:
            df = df[df["severity"].isin(f_sev)]
        if f_status:
            df = df[df["status"].isin(f_status)]
        st.dataframe(df, use_container_width=True)

        # Delete
        del_id = st.number_input(
            "Delete karne ke liye Event ID daalo", min_value=1,
            max_value=max(e["id"] for e in st.session_state.events), step=1,
        )
        if st.button("🗑️ Delete Event"):
            st.session_state.events = [e for e in st.session_state.events if e["id"] != del_id]
            save_events(st.session_state.events)
            st.rerun()

with tab3:
    if st.session_state.events:
        df = pd.DataFrame(st.session_state.events)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total Events", len(df))
        c2.metric("Open", len(df[df["status"] == "Open"]))
        c3.metric("Critical", len(df[df["severity"] == "Critical"]))
        c4.metric("Resolved", len(df[df["status"] == "Resolved"]))
        st.subheader("Severity Distribution")
        st.bar_chart(df["severity"].value_counts())
        st.subheader("Status Distribution")
        st.bar_chart(df["status"].value_counts())
    else:
        st.info("Stats ke liye pehle events add karo.")
