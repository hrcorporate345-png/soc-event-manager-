else:
    # Demo data fallback — file na bhi ho to crash nahi hoga
    SAMPLE_XML = b"""<events>
  <event>
    <timestamp>2026-12-29 09:14:22</timestamp>
    <host>WEB-SRV-01</host>
    <event_id>4625</event_id>
    <description>Failed logon attempt</description>
    <severity>High</severity>
    <source_ip>203.0.113.45</source_ip>
  </event>
  <event>
    <timestamp>2026-12-29 09:15:01</timestamp>
    <host>DC-02</host>
    <event_id>4624</event_id>
    <description>Successful logon</description>
    <severity>Low</severity>
    <source_ip>10.0.0.15</source_ip>
  </event>
  <event>
    <timestamp>2026-12-29 09:16:40</timestamp>
    <host>WEB-SRV-01</host>
    <event_id>4688</event_id>
    <description>New process created: powershell.exe -enc</description>
    <severity>Critical</severity>
    <source_ip>203.0.113.45</source_ip>
  </event>
</events>"""
    df = parse_xml(SAMPLE_XML)
    st.info("Sample data is being displayed — upload your own logs to analyze real data.")
    st.dataframe(df, use_container_width=True)
