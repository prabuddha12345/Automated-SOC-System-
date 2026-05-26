import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
from main import run_soc_pipeline
from explanation_agent import SOCExplanationAgent

# Initialize Session State to persist log data between runs
if "scored_df" not in st.session_state:
    st.session_state.scored_df = None
if "detector" not in st.session_state:
    st.session_state.detector = None
if "llm_agent" not in st.session_state:
    st.session_state.llm_agent = SOCExplanationAgent()

# ----------------- PAGE CONFIGURATION -----------------
st.set_page_config(
    page_title="AI-Powered SOC Analyst Hub",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ----------------- CUSTOM HIGH-AESTHETIC CSS -----------------
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&display=swap');
    
    html, body, [class*="css"] {
        font-family: 'Outfit', sans-serif;
    }
    
    /* Main Background & Glassmorphic containers */
    .main .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
    }
    
    /* Elegant Title Banner */
    .title-banner {
        background: linear-gradient(135deg, #1E1B4B 0%, #0F172A 100%);
        padding: 24px;
        border-radius: 16px;
        border: 1px solid rgba(99, 102, 241, 0.2);
        margin-bottom: 24px;
        box-shadow: 0 10px 30px rgba(0,0,0,0.3);
    }
    .title-text {
        font-size: 34px;
        font-weight: 700;
        color: #FFFFFF;
        margin: 0;
        letter-spacing: -0.5px;
    }
    .subtitle-text {
        font-size: 16px;
        color: #94A3B8;
        margin-top: 4px;
        margin-bottom: 0;
    }
    
    /* Premium KPI Metric Cards */
    .kpi-container {
        display: flex;
        gap: 16px;
        margin-bottom: 24px;
    }
    .kpi-card {
        flex: 1;
        background: rgba(30, 41, 59, 0.4);
        border: 1px solid rgba(255, 255, 255, 0.05);
        border-radius: 12px;
        padding: 20px;
        backdrop-filter: blur(8px);
        box-shadow: 0 4px 20px rgba(0,0,0,0.15);
        transition: all 0.3s ease;
    }
    .kpi-card:hover {
        transform: translateY(-2px);
        border-color: rgba(99, 102, 241, 0.3);
    }
    .kpi-label {
        font-size: 13px;
        font-weight: 600;
        text-transform: uppercase;
        color: #94A3B8;
        letter-spacing: 0.5px;
        margin-bottom: 6px;
    }
    .kpi-value {
        font-size: 36px;
        font-weight: 700;
        margin: 0;
    }
    
    /* Custom colored values */
    .text-cyan { color: #38BDF8; }
    .text-amber { color: #F59E0B; }
    .text-rose { color: #F43F5E; }
    
    /* Custom Alert Header styling */
    .section-header {
        font-size: 20px;
        font-weight: 600;
        color: #F8FAFC;
        margin-bottom: 12px;
        border-bottom: 2px solid rgba(99, 102, 241, 0.15);
        padding-bottom: 6px;
    }
</style>
""", unsafe_allow_html=True)

# ----------------- SIDEBAR CONTROLS -----------------
with st.sidebar:
    st.image("https://img.icons8.com/nolan/96/shield.png", width=70)
    st.markdown("### **SOC Control Center**")
    st.markdown("Configure parameters for log generator and anomaly engine.")
    
    num_normal = st.slider("Benign Log Count", min_value=100, max_value=1000, value=350, step=50)
    num_anomalies = st.slider("Anomaly Scenarios", min_value=2, max_value=15, value=4, step=1)
    
    st.markdown("---")
    st.markdown("### **Threat Detection Settings**")
    model_choice = st.selectbox("Active ML Algorithm", ["Isolation Forest (Primary)", "Random Forest (Baseline)"])
    
    st.markdown("---")
    # Trigger Pipeline Run
    run_btn = st.button("🔄 Generate & Process Logs", use_container_width=True, type="primary")

# ----------------- PIPELINE EXECUTION TRIGGER -----------------
# Run automatically on startup if session state is empty
if st.session_state.scored_df is None or run_btn:
    with st.spinner("Processing system logs... Running feature extraction, fitting ML models, and ranking risk scores..."):
        df, model = run_soc_pipeline(num_normal=num_normal, num_anomalies=num_anomalies)
        
        # Fit Random Forest Baseline if labels exist
        # We can construct a simple supervised label by treating confirmed injected anomalies as the labels
        # Isolation Forest is fitted unsupervised on raw features.
        # For demonstrating the RF baseline, we'll train it using anomalies generated.
        df_cleaned, df_features = df, df.drop(columns=["anomaly_flag", "anomaly_score", "risk_score", "risk_level", "risk_reasons"])
        from data_processing import preprocess_logs
        _, X_feats = preprocess_logs(df_cleaned)
        
        # Supervised target (malicious vs benign IPs / attributes)
        # In a real SOC, this represents historical analyst triage decisions
        y_labels = df_cleaned["source_ip"].apply(lambda ip: 1 if ip in ["198.51.100.99", "203.0.113.88", "192.168.1.205"] else 0)
        model.fit_supervised_baseline(X_feats, y_labels)
        
        st.session_state.scored_df = df
        st.session_state.detector = model
        st.success("SOC System active. Pipeline processed successfully!")

# Retrieve pipeline results
scored_df = st.session_state.scored_df
detector = st.session_state.detector

# ----------------- HEADER & BANNER -----------------
st.markdown("""
<div class="title-banner">
    <div class="title-text">🛡️ AI-Powered Cyber Defense SOC System</div>
    <div class="subtitle-text">Next-Generation Business Security Monitoring, Intelligent ML Triaging, & Generative Incident Response Playbooks</div>
</div>
""", unsafe_allow_html=True)

# ----------------- ENTERPRISE OVERVIEW (KPI CARDS) -----------------
total_logs = len(scored_df)
ml_anomalies = int(scored_df["anomaly_flag"].sum())
high_risk = int((scored_df["risk_level"] == "High").sum())

st.markdown(f"""
<div class="kpi-container">
    <div class="kpi-card">
        <div class="kpi-label">Enterprise Log Volume</div>
        <div class="kpi-value text-cyan">{total_logs:,}</div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label">ML Anomalies Identified</div>
        <div class="kpi-value text-amber">{ml_anomalies}</div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label">Critical High-Risk Threats</div>
        <div class="kpi-value text-rose">{high_risk}</div>
    </div>
</div>
""", unsafe_allow_html=True)

# ----------------- MAIN LAYOUT: TABBED SECURITY VIEWS -----------------
tab1, tab2, tab3 = st.tabs(["🚨 Incident Triage Queue", "📊 Analytical Insights", "📂 Complete Log Database"])

# --- TAB 1: INCIDENT TRIAGE QUEUE (MAIN USER ACTION PLACE) ---
with tab1:
    col_left, col_right = st.columns([1.2, 1.0])
    
    with col_left:
        st.markdown("<div class='section-header'>Prioritized Incident Queue</div>", unsafe_allow_html=True)
        st.markdown("Filter alerts by risk severity below and select an incident to trigger AI analysis.")
        
        # Risk filter chips
        severity_filter = st.multiselect(
            "Filter Queue Severity:", 
            ["High", "Medium", "Low"], 
            default=["High", "Medium"]
        )
        
        # Filter data
        filtered_alerts = scored_df[scored_df["risk_level"].isin(severity_filter)].reset_index()
        
        if filtered_alerts.empty:
            st.info("No active alerts matching selected severity filters.")
        else:
            # Format display rows
            display_df = filtered_alerts.copy()
            display_df["alert_id"] = display_df.index
            
            # Show a visually appealing selection table
            st.dataframe(
                display_df[["alert_id", "timestamp", "source_ip", "user_name", "action", "risk_score", "risk_level", "risk_reasons"]],
                use_container_width=True,
                column_config={
                    "alert_id": "Alert ID",
                    "timestamp": "Time",
                    "source_ip": "Source IP",
                    "user_name": "User",
                    "action": "Action",
                    "risk_score": st.column_config.ProgressColumn(
                        "Risk Score",
                        help="Continuous Unified Threat Risk (0.0 to 10.0)",
                        format="%.1f",
                        min_value=0.0,
                        max_value=10.0
                    ),
                    "risk_level": "Severity",
                    "risk_reasons": "Rule Triggers"
                },
                hide_index=True
            )
            
            # Select Alert dropdown
            st.markdown("---")
            alert_to_triage = st.selectbox(
                "👉 Select Incident ID to Triage with Generative Copilot:",
                options=display_df["alert_id"].tolist(),
                format_func=lambda x: f"Alert ID {x} | {display_df.loc[x, 'timestamp'].strftime('%H:%M:%S')} | {display_df.loc[x, 'risk_level']} Risk ({display_df.loc[x, 'action']})"
            )
            
    with col_right:
        st.markdown("<div class='section-header'>Copilot Generative Investigation</div>", unsafe_allow_html=True)
        
        if 'alert_to_triage' in locals():
            selected_row = display_df.loc[alert_to_triage].to_dict()
            
            # Display current selection metadata
            st.caption(f"Analyzing log event from **{selected_row['source_ip']}** (User: **{selected_row['user_name']}**)")
            
            # Trigger LangChain agent
            with st.spinner("Generative Copilot is reading packet parameters & writing playbook..."):
                report = st.session_state.llm_agent.generate_incident_report(selected_row)
                
            # Embed report in beautiful container
            st.markdown(report)
        else:
            st.info("Select an active incident from the left pane to initialize Copilot investigation.")

# --- TAB 2: ANALYTICAL INSIGHTS (VISUALIZATIONS) ---
with tab2:
    st.markdown("<div class='section-header'>SOC Telemetry & Anomaly Analysis</div>", unsafe_allow_html=True)
    
    col_v1, col_v2 = st.columns(2)
    
    with col_v1:
        st.markdown("#### **Unified Risk Distribution**")
        risk_counts = scored_df["risk_level"].value_counts().reset_index()
        fig_pie = px.pie(
            risk_counts, 
            names="risk_level", 
            values="count",
            color="risk_level",
            color_discrete_map={"High": "#F43F5E", "Medium": "#F59E0B", "Low": "#38BDF8"},
            hole=0.4
        )
        fig_pie.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#E2E8F0")
        st.plotly_chart(fig_pie, use_container_width=True)
        
    with col_v2:
        st.markdown("#### **Threat Actions breakdown by Severity**")
        fig_bar = px.histogram(
            scored_df, 
            x="action", 
            color="risk_level",
            color_discrete_map={"High": "#F43F5E", "Medium": "#F59E0B", "Low": "#38BDF8"},
            barmode="group"
        )
        fig_bar.update_layout(
            paper_bgcolor="rgba(0,0,0,0)", 
            plot_bgcolor="rgba(0,0,0,0)", 
            font_color="#E2E8F0",
            xaxis_title="Action Logged",
            yaxis_title="Event Count"
        )
        st.plotly_chart(fig_bar, use_container_width=True)

    st.markdown("---")
    st.markdown("#### **Volume Anomalies Over Time**")
    # Time-series of network bytes
    time_series_df = scored_df.copy()
    time_series_df["is_anomaly"] = time_series_df["anomaly_flag"].apply(lambda x: "Outlier Event" if x else "Baseline Activity")
    
    fig_scatter = px.scatter(
        time_series_df,
        x="timestamp",
        y="bytes_transferred",
        color="is_anomaly",
        color_discrete_map={"Outlier Event": "#F43F5E", "Baseline Activity": "#38BDF8"},
        size="risk_score",
        hover_data=["source_ip", "user_name", "action", "risk_level"]
    )
    fig_scatter.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", 
        plot_bgcolor="rgba(0,0,0,0)", 
        font_color="#E2E8F0",
        xaxis_title="Time of Log Event",
        yaxis_title="Payload Volume (Bytes)"
    )
    st.plotly_chart(fig_scatter, use_container_width=True)

# --- TAB 3: COMPLETE LOG DATABASE ---
with tab3:
    st.markdown("<div class='section-header'>Corporate Operational Logs Console</div>", unsafe_allow_html=True)
    st.markdown("Full search capability across raw and parsed corporate data logs.")
    
    # Simple search bar
    search_query = st.text_input("🔍 Search Database (IP, Username, Action, Status):", "")
    
    if search_query:
        query_mask = (
            scored_df["source_ip"].str.contains(search_query, case=False) |
            scored_df["destination_ip"].str.contains(search_query, case=False) |
            scored_df["user_name"].str.contains(search_query, case=False) |
            scored_df["action"].str.contains(search_query, case=False) |
            scored_df["status"].str.contains(search_query, case=False)
        )
        filtered_db = scored_df[query_mask]
    else:
        filtered_db = scored_df
        
    st.dataframe(filtered_db, use_container_width=True)
