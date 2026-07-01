# main.py - the main app

import streamlit as st
import pandas as pd
from pathlib import Path
import os
from datetime import datetime

from utils.file_analyzer import FileAnalyzer
from utils.url_analyzer import URLAnalyzer
from utils.email_analyzer import EmailAnalyzer
from utils.phone_analyzer import PhoneAnalyzer
from database import ThreatDatabase


# Page config
st.set_page_config(
    page_title="Cyber Threat Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# CSS for styling
st.markdown("""
    <style>
    .threat-safe { color: #2ecc71; font-weight: bold; }
    .threat-suspicious { color: #f39c12; font-weight: bold; }
    .threat-threat { color: #e74c3c; font-weight: bold; }
    .threat-error { color: #95a5a6; font-weight: bold; }
    
    .metric-box {
        background-color: #f8f9fa;
        padding: 15px;
        border-radius: 5px;
        border-left: 4px solid #3498db;
    }
    </style>
""", unsafe_allow_html=True)
# Initialize session state
if 'db' not in st.session_state:
    st.session_state.db = ThreatDatabase()
if 'file_history' not in st.session_state:
    st.session_state.file_history = []
if 'url_history' not in st.session_state:
    st.session_state.url_history = []
if 'email_history' not in st.session_state:
    st.session_state.email_history = []
if 'phone_history' not in st.session_state:
    st.session_state.phone_history = []
def get_threat_color(threat_status):
    # return emoji for threat status
    colors = {
        'SAFE': '🟢',
        'SUSPICIOUS': '🟡',
        'THREAT': '🔴',
        'ERROR': '⚫'
    }
    return colors.get(threat_status, '⚪')


def display_threat_result(result, threat_type):
    # display the results nicely
    col1, col2, col3 = st.columns(3)
    
    status_icon = get_threat_color(result['threat_status'])
    
    with col1:
        st.metric("Status", f"{status_icon} {result['threat_status']}")
    
    with col2:
        st.metric("Threat Level", result['threat_level'])
    
    with col3:
        st.metric("Type", result['threat_type'])
    
    with st.expander("View Details"):
        if threat_type == 'file':
            st.write(f"**Filename:** {result.get('filename', 'N/A')}")
            st.write(f"**Size:** {result.get('file_size', 0)} bytes")
            st.write(f"**Extension:** {result.get('file_extension', 'N/A')}")
            st.write(f"**Hash:** `{result.get('file_hash', 'N/A')}`")
        
        elif threat_type == 'url':
            st.write(f"**URL:** {result.get('url', 'N/A')}")
            components = result.get('components', {})
            st.write(f"**Domain:** {components.get('domain', 'N/A')}")
            st.write(f"**Scheme:** {components.get('scheme', 'N/A')}")
        
        elif threat_type == 'email':
            st.write(f"**Email:** {result.get('email', 'N/A')}")
            st.write(f"**Domain:** {result.get('domain', 'N/A')}")
            st.write(f"**Valid Format:** {'OK' if result.get('is_valid') else 'Bad'}")
        
        elif threat_type == 'phone':
            st.write(f"**Phone Number:** {result.get('phone_number', 'N/A')}")
            st.write(f"**Normalized:** {result.get('normalized', 'N/A')}")
            st.write(f"**Country:** {result.get('country', 'N/A')}")
            st.write(f"**Valid Format:** {'✓' if result.get('is_valid') else '✗'}")
        
        st.write(f"**Details:** {result.get('details', 'N/A')}")


def save_to_database(result, threat_type):
    # save result to database
    db = st.session_state.db
    
    try:
        if threat_type == 'file':
            input_data = result['filename']
            extra_data = {
                'filename': result.get('filename', ''),
                'file_size': result.get('file_size', 0),
                'file_extension': result.get('file_extension', ''),
                'file_hash': result.get('file_hash', '')
            }
        elif threat_type == 'url':
            input_data = result['url']
            components = result.get('components', {})
            extra_data = {
                'domain': components.get('domain', ''),
                'scheme': components.get('scheme', '')
            }
        elif threat_type == 'email':
            input_data = result['email']
            extra_data = {
                'domain': result.get('domain', ''),
                'is_valid': result.get('is_valid', False)
            }
        elif threat_type == 'phone':
            input_data = result['phone_number']
            extra_data = {
                'normalized': result.get('normalized', ''),
                'country': result.get('country', ''),
                'country_code': result.get('country_code', '')
            }
        else:
            input_data = str(result)
            extra_data = None
        
        success = db.save_threat(
            threat_type=threat_type.upper(),
            input_data=input_data,
            threat_status=result['threat_status'],
            threat_level=result['threat_level'],
            details=result['details'],
            extra_data=extra_data
        )
        
        if success:
            st.success(f"✓ {threat_type.upper()} threat saved to database!")
        else:
            st.error(f"Failed to save {threat_type} to database")
    
    except Exception as e:
        st.error(f"Database error: {str(e)}")


# Main app
def main():
    # entry point
    
    st.markdown('<div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 20px; border-radius: 10px; margin-bottom: 20px;"><h1 style="color: white; margin: 0;">🛡️ Cyber Threat Detection System</h1><p style="color: white; margin: 5px 0 0 0;">Advanced threat analysis platform</p></div>', unsafe_allow_html=True)
    
    st.sidebar.title("🔍 Navigation")
    page = st.sidebar.radio(
        "Select Analysis Type:",
        ["📊 Dashboard", "📄 File Analysis", "🌐 URL Analysis", 
         "📧 Email Analysis", "☎️ Phone Analysis", "📈 Statistics", "💾 Database"]
    )
    
    if page == "📊 Dashboard":
        dashboard_page()
    
    elif page == "📄 File Analysis":
        file_analysis_page()
    
    elif page == "🌐 URL Analysis":
        url_analysis_page()
    
    elif page == "📧 Email Analysis":
        email_analysis_page()
    
    elif page == "☎️ Phone Analysis":
        phone_analysis_page()
    
    elif page == "📈 Statistics":
        statistics_page()
    
    elif page == "💾 Database":
        database_management_page()
def dashboard_page():
    # Dashboard with stats
    
    st.header("📊 Dashboard Overview")
    st.markdown("Real-time threat detection summary")
    st.divider()
    
    db = st.session_state.db
    stats = db.get_statistics()
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("📄 Files Scanned", stats.get('FILEs', 0))
    
    with col2:
        st.metric("🌐 URLs Checked", stats.get('URLs', 0))
    
    with col3:
        st.metric("📧 Emails Analyzed", stats.get('EMAILs', 0))
    
    with col4:
        st.metric("☎️ Phones Verified", stats.get('PHONEs', 0))
    
    st.divider()
    
    st.subheader("🔴 Active Threats")
    threat_col1, threat_col2, threat_col3, threat_col4 = st.columns(4)
    
    all_threats = db.get_all_threats()
    file_threats = len([t for t in all_threats if t['threat_type'] == 'FILE' and t['threat_status'] == 'THREAT'])
    url_threats = len([t for t in all_threats if t['threat_type'] == 'URL' and t['threat_status'] == 'THREAT'])
    email_threats = len([t for t in all_threats if t['threat_type'] == 'EMAIL' and t['threat_status'] == 'THREAT'])
    phone_threats = len([t for t in all_threats if t['threat_type'] == 'PHONE' and t['threat_status'] == 'THREAT'])
    
    with threat_col1:
        st.metric("File Threats", file_threats, delta=None)
    
    with threat_col2:
        st.metric("URL Threats", url_threats, delta=None)
    
    with threat_col3:
        st.metric("Email Threats", email_threats, delta=None)
    
    with threat_col4:
        st.metric("Phone Threats", phone_threats, delta=None)
    
    st.divider()
    st.info("💡 Tip: Start by analyzing a file, URL, email, or phone number to get started!")


def file_analysis_page():
    # analyze files
    
    st.header("📄 File Threat Analysis")
    st.markdown("Upload or select files to scan for malware and suspicious content")
    st.divider()
    
    uploaded_file = st.file_uploader("📤 Upload file:", key="file_upload")
    
    if uploaded_file:
        temp_path = f"temp_{uploaded_file.name}"
        with open(temp_path, "wb") as f:
            f.write(uploaded_file.getbuffer())
        
        st.success(f"✅ Analyzing: **{uploaded_file.name}**")
        
        result = FileAnalyzer.analyze_file(temp_path)
        
        st.markdown("### 📋 Results")
        display_threat_result(result, 'file')
        
        if st.button("Save to DB", key="save_file"):
            save_to_database(result, 'file')
            st.success("✓ Saved to database!")
        
        os.remove(temp_path)
    
    st.divider()
    st.subheader("📁 Or enter file path:")
    
    file_path = st.text_input("File path:", placeholder="C:/path/file.exe")
    
    if file_path and st.button("🔍 Analyze", key="manual_file"):
        if os.path.exists(file_path):
            result = FileAnalyzer.analyze_file(file_path)
            st.markdown("### 📋 Results")
            display_threat_result(result, 'file')
            
            if st.button("Save to DB", key="save_manual_file"):
                save_to_database(result, 'file')
                st.success("✓ Saved!")
        else:
            st.error("❌ File not found!")


# ==================== URL ANALYSIS PAGE ====================
def url_analysis_page():
    # analyze urls
    
    st.header("🌐 URL Threat Detection")
    st.markdown("Check URLs for phishing, malware, and homograph attacks")
    st.divider()
    
    url = st.text_input("Enter URL:", placeholder="https://example.com")
    
    if url and st.button("🔍 Analyze URL"):
        st.markdown("### 📋 Results")
        result = URLAnalyzer.analyze_url(url)
        display_threat_result(result, 'url')
        
        if st.button("Save to DB", key="save_url"):
            save_to_database(result, 'url')
            st.success("✓ Saved!")
    
    st.divider()
    st.subheader("📋 Batch Analysis")
    
    urls_text = st.text_area("Enter URLs (one per line):", placeholder="https://example1.com\nhttps://example2.com", height=100)
    
    if urls_text and st.button("🔍 Analyze Multiple URLs"):
        urls = [u.strip() for u in urls_text.split('\n') if u.strip()]
        results = URLAnalyzer.batch_analyze_urls(urls)
        
        st.markdown("### 📊 Results")
        
        df_data = []
        for result in results:
            df_data.append({
                'URL': result['url'],
                'Status': result['threat_status'],
                'Level': result['threat_level']
            })
        st.dataframe(df_data, use_container_width=True)
        
        # Save all results
        if st.button("💾 Save All to Database", key="save_batch_url"):
            for result in results:
                save_to_database(result, 'url')
            st.success(f"✓ {len(results)} results saved!")


# ==================== EMAIL ANALYSIS PAGE ====================
def email_analysis_page():
    # check emails for threats
    
    st.header("📧 Email Threat Detection")
    st.markdown("Detect spoofing, phishing, and suspicious email domains")
    st.divider()
    
    email = st.text_input("Enter email:", placeholder="user@example.com")
    
    if email and st.button("🔍 Analyze Email"):
        st.markdown("### 📋 Results")
        result = EmailAnalyzer.analyze_email(email)
        display_threat_result(result, 'email')
        
        if st.button("Save to DB", key="save_email"):
            save_to_database(result, 'email')
            st.success("✓ Saved!")
    
    st.divider()
    st.subheader("📋 Batch Analysis")
    
    emails_text = st.text_area("Enter emails (one per line):", placeholder="user1@example.com\nuser2@example.com", height=100)
    
    if emails_text and st.button("🔍 Analyze Multiple Emails"):
        emails = [e.strip() for e in emails_text.split('\n') if e.strip()]
        results = EmailAnalyzer.batch_analyze_emails(emails)
        
        st.markdown("### 📊 Results")
        
        df_data = []
        for result in results:
            df_data.append({
                'Email': result['email'],
                'Status': result['threat_status'],
                'Level': result['threat_level'],
                'Domain': result['domain']
            })
        
        df = pd.DataFrame(df_data)
        st.dataframe(df, use_container_width=True)
        
        if st.button("💾 Save All", key="save_batch_email"):
            for result in results:
                save_to_database(result, 'email')
            st.success(f"✓ {len(results)} results saved!")


def phone_analysis_page():
    # analyze phone numbers
    
    st.header("☎️ Phone Number Verification")
    st.markdown("Verify phone numbers and detect spam patterns")
    st.divider()
    
    phone = st.text_input("Enter phone:", placeholder="+1-555-123-4567")
    
    if phone and st.button("🔍 Analyze Phone"):
        st.markdown("### 📋 Results")
        result = PhoneAnalyzer.analyze_phone_number(phone)
        display_threat_result(result, 'phone')
        
        if st.button("Save to DB", key="save_phone"):
            save_to_database(result, 'phone')
            st.success("✓ Saved!")
    
    st.divider()
    st.subheader("📋 Batch Phone Analysis")
    
    phones_text = st.text_area("Enter phones (one per line):", placeholder="+1-555-123-4567\n+44-123-456-7890", height=100)
    
    if phones_text and st.button("🔍 Analyze Multiple Phones"):
        phones = [p.strip() for p in phones_text.split('\n') if p.strip()]
        results = PhoneAnalyzer.batch_analyze_phone_numbers(phones)
        
        st.markdown("### 📊 Results")
        
        df_data = []
        for result in results:
            df_data.append({
                'Phone Number': result['phone_number'],
                'Status': result['threat_status'],
                'Level': result['threat_level'],
                'Country': result['country']
            })
        
        df = pd.DataFrame(df_data)
        st.dataframe(df, use_container_width=True)
        
        if st.button("💾 Save All", key="save_batch_phone"):
            for result in results:
                save_to_database(result, 'phone')
            st.success(f"✓ {len(results)} results saved!")


def statistics_page():
    # show stats from database
    
    st.header("📈 Threat Statistics")
    st.markdown("Detailed analysis and reporting of all threats")
    st.divider()
    
    db = st.session_state.db
    
    tab1, tab2, tab3, tab4, tab5 = st.tabs(
        ["📊 Overview", "📄 Files", "🌐 URLs", "📧 Emails", "☎️ Phones"]
    )
    
    with tab1:
        st.subheader("Global Statistics")
        stats = db.get_statistics()
        
        col1, col2 = st.columns(2)
        with col1:
            st.metric("📄 Files", stats.get('FILEs', 0))
            st.metric("🌐 URLs", stats.get('URLs', 0))
        with col2:
            st.metric("📧 Emails", stats.get('EMAILs', 0))
            st.metric("☎️ Phones", stats.get('PHONEs', 0))
    
    with tab2:
        st.subheader("📄 File Threats")
        file_threats = db.get_threats_by_type('FILE')
        
        if file_threats:
            df = pd.DataFrame(file_threats)
            st.dataframe(df, use_container_width=True)
            
            threat_count = len([t for t in file_threats if t['threat_status'] == 'THREAT'])
            st.metric(f"Threats Found", f"{threat_count}/{len(file_threats)}")
        else:
            st.info("No file threats yet.")
    
    with tab3:
        st.subheader("🌐 URL Threats")
        url_threats = db.get_threats_by_type('URL')
        
        if url_threats:
            df = pd.DataFrame(url_threats)
            st.dataframe(df, use_container_width=True)
            
            threat_count = len([t for t in url_threats if t['threat_status'] == 'THREAT'])
            st.metric(f"Threats Found", f"{threat_count}/{len(url_threats)}")
        else:
            st.info("No URL threats yet.")
    
    with tab4:
        st.subheader("📧 Email Threats")
        email_threats = db.get_threats_by_type('EMAIL')
        
        if email_threats:
            df = pd.DataFrame(email_threats)
            st.dataframe(df, use_container_width=True)
            
            threat_count = len([t for t in email_threats if t['threat_status'] == 'THREAT'])
            st.metric(f"Threats Found", f"{threat_count}/{len(email_threats)}")
        else:
            st.info("No email threats yet.")
    
    with tab5:
        st.subheader("☎️ Phone Threats")
        phone_threats = db.get_threats_by_type('PHONE')
        
        if phone_threats:
            df = pd.DataFrame(phone_threats)
            st.dataframe(df, use_container_width=True)
            
            threat_count = len([t for t in phone_threats if t['threat_status'] == 'THREAT'])
            st.metric(f"Threats Found", f"{threat_count}/{len(phone_threats)}")
        else:
            st.info("No phone threats yet.")


def database_management_page():
    # manage the database
    
    st.header("💾 Database Management")
    st.warning("⚠️ Be careful with these operations!")
    st.divider()
    
    db = st.session_state.db
    
    st.subheader("📊 Database Size")
    
    col1, col2 = st.columns(2)
    
    with col1:
        file_threats = db.get_threats_by_type('FILE')
        st.metric("📄 Files", len(file_threats))
    
    with col2:
        url_threats = db.get_threats_by_type('URL')
        st.metric("🌐 URLs", len(url_threats))
    
    col3, col4 = st.columns(2)
    
    with col3:
        email_threats = db.get_threats_by_type('EMAIL')
        st.metric("📧 Emails", len(email_threats))
    
    with col4:
        phone_threats = db.get_threats_by_type('PHONE')
        st.metric("☎️ Phones", len(phone_threats))
    
    st.divider()
    st.subheader("🔧 Operations")
    
    col_op1, col_op2 = st.columns(2)
    
    with col_op1:
        if st.button("📥 Export Data"):
            st.info("Export function coming soon...")
    
    with col_op2:
        if st.button("🗑️ Clear All Data"):
            if st.checkbox("✓ I understand and want to delete all data"):
                if db.delete_all():
                    st.success("✓ Database cleared!")
                    st.rerun()
                else:
                    st.error("✗ Failed to clear database!")
    
    st.divider()
    st.info("📁 Database file: `data/threat_db.sqlite`")


if __name__ == "__main__":
    main()
