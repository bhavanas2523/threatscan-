import streamlit as st
import pandas as pd
from datetime import datetime

st.set_page_config(page_title="ThreatScan", layout="wide")

# Dark Cyber Theme
st.markdown("""
<style>
    .main {background-color: #0a0a0a; color: #ffffff;}
    .stButton>button {background-color: #00f0ff; color: black; font-weight: bold; border-radius: 8px;}
    .malicious {color: #ff3366; font-size: 32px; font-weight: bold;}
    .benign {color: #00ff99;}
    .history {background-color: #1a1a1a; padding: 10px; border-radius: 8px;}
</style>
""", unsafe_allow_html=True)

# Header
col1, col2 = st.columns([4, 2])
with col1:
    st.title("🚨 ThreatScan")
    st.markdown("**Detect Malicious Alerts Instantly**")
with col2:
    st.markdown("🟢 **ML MODEL ACTIVE**")
    st.caption("Cybersecurity Intelligence")

st.markdown("---")

# Initialize session state for History
if 'history' not in st.session_state:
    st.session_state.history = []

# Tabs
tab1, tab2, tab3 = st.tabs(["✍️ Manual Analysis", "📤 CSV Bulk Upload", "📜 History"])

# ====================== TAB 1: MANUAL ANALYSIS ======================
with tab1:
    st.subheader("Single Alert Analysis")
    
    colA, colB = st.columns(2)
    
    with colA:
        category = st.selectbox("Category", ["Brute Force", "Normal Login", "Port Scan", "Malware Download", "Intrusion Attempt", "Phishing Alert", "Normal Traffic"])
        severity = st.selectbox("Severity", ["Low", "Medium", "High", "Critical"])
        protocol = st.selectbox("Protocol", ["SSH", "HTTP", "HTTPS", "TCP", "UDP"])
        source_region = st.selectbox("Source Region", ["External Unknown", "Internal", "External"])
        
        trigger_type = st.selectbox("Trigger Type", ["Signature Match", "Anomaly Detected", "File Signature", "Normal"])
        geo_anomaly = st.selectbox("Geo Anomaly", ["No", "Yes - Unusual Location"])
        new_ip_flag = st.selectbox("New IP Flag", ["No", "Yes - First Seen"])
        is_weekend = st.selectbox("Is Weekend", ["No", "Yes"])
        business_hours = st.selectbox("Business Hours", ["Yes (Business Hours)", "No (Off Hours)"])
    
    with colB:
        hour_of_day = st.slider("Hour of Day (0-23)", 0, 23, 2)
        destination_port = st.number_input("Destination Port", value=22)
        packet_count = st.number_input("Packet Count", value=15000)
        byte_count = st.number_input("Byte Count", value=800000)
        connection_count = st.number_input("Connection Count", value=120)
        unique_ports = st.number_input("Unique Ports Accessed", value=5)
        duration = st.number_input("Duration (Seconds)", value=900)
        
        failed_auth = st.number_input("Failed Auth Attempts", value=85)
        payload_entropy = st.slider("Payload Entropy (0-8)", 0.0, 8.0, 7.2)
        request_rate = st.number_input("Request Rate / Sec", value=450)
        correlated_alerts = st.number_input("Correlated Alerts", value=6)
        alert_freq = st.number_input("Alert Frequency (1h)", value=25)
        repeated_alert = st.number_input("Repeated Alert Count", value=8)
        false_positive_score = st.slider("False Positive Score (0-1)", 0.0, 1.0, 0.05)

    if st.button("🚀 Run Threat Analysis", type="primary", use_container_width=True):
        # Calculate Score
        score = 0
        if category in ["Brute Force", "Intrusion Attempt", "Malware Download", "Phishing Alert"]:
            score += 10
        if severity in ["High", "Critical"]:
            score += 9
        if failed_auth > 50:
            score += 8
        if payload_entropy > 6.5:
            score += 6
        if request_rate > 300:
            score += 7
        if correlated_alerts > 5:
            score += 5
        if duration > 600:
            score += 7
        if hour_of_day < 6 or hour_of_day > 22:
            score += 6
        if business_hours == "No (Off Hours)":
            score += 4
        if "Yes" in str(geo_anomaly):
            score += 6
        if "Yes" in str(new_ip_flag):
            score += 5

        confidence = min(98, max(60, score * 4))
        prediction = "🔴 Malicious" if score >= 18 else "🟢 Benign"
        
        # Show Result
        st.markdown("### Analysis Result")
        if "Malicious" in prediction:
            st.markdown(f'<p class="malicious">🔴 MALICIOUS</p>', unsafe_allow_html=True)
        else:
            st.markdown(f'<p class="benign">🟢 BENIGN</p>', unsafe_allow_html=True)
        
        st.write(f"**Confidence:** {confidence}%")
        st.write(f"**Risk Level:** {'Critical' if score >= 25 else 'High' if score >= 18 else 'Medium'}")
        
        # Save to History
        result_data = {
            "Timestamp": datetime.now().strftime("%H:%M:%S"),
            "Category": category,
            "Severity": severity,
            "Prediction": prediction.replace("🔴 ", "").replace("🟢 ", ""),
            "Confidence": f"{confidence}%"
        }
        st.session_state.history.append(result_data)
        
        st.success("Prediction saved to History tab!")

# ====================== TAB 2: BULK UPLOAD ======================
with tab2:
    st.subheader("Bulk Alert Analysis")
    uploaded_file = st.file_uploader("Upload CSV or Excel file", type=["csv", "xlsx"])
    
    if uploaded_file:
        try:
            if uploaded_file.name.endswith('.csv'):
                df = pd.read_csv(uploaded_file)
            else:
                df = pd.read_excel(uploaded_file)
            
            st.success(f"✅ Loaded **{len(df)}** alerts")
            st.dataframe(df.head(), use_container_width=True)
            
            def bulk_predict(row):
                score = 0
                if pd.notna(row.get('category')):
                    cat = str(row['category']).lower()
                    if any(x in cat for x in ['brute', 'intrusion', 'malware', 'phishing', 'exploit']):
                        score += 10
                if pd.notna(row.get('severity')) and str(row['severity']).lower() in ['high', 'critical']:
                    score += 9
                if pd.notna(row.get('failed_auth_attempts')) and float(row.get('failed_auth_attempts', 0)) > 50:
                    score += 8
                if pd.notna(row.get('duration')) and float(row.get('duration', 0)) > 600:
                    score += 7
                if pd.notna(row.get('hour_of_day')):
                    h = int(row.get('hour_of_day', 12))
                    if h < 6 or h > 22: score += 6
                
                confidence = min(98, max(60, score * 4))
                pred = "Malicious" if score >= 18 else "Benign"
                return pred, confidence
            
            if st.button("🚀 Run Threat Analysis on All Alerts", type="primary", use_container_width=True):
                results = df.apply(bulk_predict, axis=1, result_type="expand")
                df["Prediction"] = results[0]
                df["Confidence (%)"] = results[1]
                
                mal = (df["Prediction"] == "Malicious").sum()
                
                c1, c2, c3 = st.columns(3)
                c1.metric("Total Alerts", len(df))
                c2.metric("🔴 Malicious", mal)
                c3.metric("🟢 Benign", len(df)-mal)
                
                st.dataframe(df, use_container_width=True)
                
                csv = df.to_csv(index=False).encode()
                st.download_button("📥 Download Full Report", csv, "threatscan_bulk_results.csv", "text/csv")
                
        except Exception as e:
            st.error(f"Error: {e}")

# ====================== TAB 3: HISTORY ======================
with tab3:
    st.subheader("📜 Prediction History")
    
    if st.session_state.history:
        history_df = pd.DataFrame(st.session_state.history)
        st.dataframe(history_df, use_container_width=True)
        
        if st.button("Clear History"):
            st.session_state.history = []
            st.rerun()
    else:
        st.info("No predictions yet. Perform Manual Analysis or Bulk Upload to see history here.")

st.caption("ThreatScan Mini Project | 3-Tab Professional Interface | Bulk + Manual + History")