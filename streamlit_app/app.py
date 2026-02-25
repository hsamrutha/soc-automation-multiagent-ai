import streamlit as st
import json, os, glob, tempfile
from agents.coordinator_agents import CoordinatorAgent

st.set_page_config(page_title="AI Threat Intelligence Dashboard", layout="wide")
st.title("AI Threat Intelligence Dashboard")

# Paths
REPORTS_DIR = os.path.join(os.getcwd(), "data", "pdf_pipeline_results")
os.makedirs(REPORTS_DIR, exist_ok=True)

# Coordinator instance (cached)
@st.cache_resource
def get_coordinator():
    return CoordinatorAgent()

coord = get_coordinator()

# -------------------------
# SIDEBAR CONTROLS
# -------------------------
st.sidebar.header("Actions")

# PDF Upload
uploaded = st.sidebar.file_uploader("Upload PDF Threat Report", type=["pdf"])
run_button = st.sidebar.button("Analyze uploaded PDF")

# URL INPUT
st.sidebar.markdown("---")
st.sidebar.subheader("Analyze a URL")
url_input = st.sidebar.text_input("Enter URL to analyze", placeholder="https://www.cisa.gov/...")
analyze_url_button = st.sidebar.button("Analyze URL")

# Saved Reports
st.sidebar.markdown("---")
st.sidebar.subheader("Saved reports")

reports = sorted(glob.glob(os.path.join(REPORTS_DIR, "report_*.json")), reverse=True)
for r in reports[:10]:
    name = os.path.basename(r)
    if st.sidebar.button(f"Load {name}"):
        with open(r, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        st.session_state["last_result"] = loaded


# -------------------------
# PDF ANALYSIS
# -------------------------
if uploaded and run_button:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tmp:
        tmp.write(uploaded.read())
        tmp_path = tmp.name

    with st.spinner("Analyzing PDF..."):
        try:
            result = coord.run_pdf_pipeline(tmp_path)
            st.success("PDF analysis complete!")
            st.session_state["last_result"] = result
        except Exception as e:
            st.error(f"PDF analysis failed: {e}")


# -------------------------
# URL ANALYSIS
# -------------------------
if analyze_url_button:
    url = (url_input or "").strip()

    if not url.startswith("http"):
        st.sidebar.error("❌ Enter a valid URL (must start with http or https).")
    else:
        with st.spinner("Fetching & analyzing URL..."):
            try:
                result = coord.run_fetch_and_map(url)
                result["source"] = url
                st.success("URL analysis complete!")
                st.session_state["last_result"] = result
            except Exception as e:
                st.error(f"URL analysis failed: {e}")


# -------------------------
# DISPLAY RESULTS
# -------------------------
if "last_result" in st.session_state:
    result = st.session_state["last_result"]

    st.header("Summary")

    summary = result.get("summary", {})

    if isinstance(summary, dict):
        st.subheader("Executive summary")
        st.write(summary.get("summary", "No summary available."))

        # IOCs
        st.subheader("Indicators of Compromise (IOCs)")
        iocs = summary.get("indicators_of_compromise", summary.get("iocs", {}))
        ips = iocs.get("ips", [])
        domains = iocs.get("domains", [])
        hashes = iocs.get("hashes", [])

        ioc_rows = [{"type": "ip", "value": ip} for ip in ips] + \
                    [{"type": "domain", "value": d} for d in domains] + \
                    [{"type": "hash", "value": h} for h in hashes]

        if ioc_rows:
            st.table(ioc_rows)
        else:
            st.info("No IOCs found.")

        # TTPs
        st.subheader("TTPs")
        for t in summary.get("ttps", []):
            st.write("- " + t)

        # Remediation
        st.subheader("Remediation suggestions")
        for rmd in summary.get("remediation_suggestions", []):
            st.write("- " + rmd)

    else:
        st.write(summary)

    # MITRE Mapping
    st.header("MITRE Mapping (LLM)")
    st.write(result.get("mitre_llm", "No MITRE mapping available."))

    # Runbook
    st.header("Runbook")
    st.code(result.get("runbook", ""), language="bash")

    # -------------------------
    # DOWNLOAD OPTIONS
    # -------------------------
    col1, col2 = st.columns(2)
    with col1:
        st.download_button(
            "Download JSON",
            json.dumps(result, indent=2),
            "threat_report.json",
            "application/json"
        )
    with col2:
        summary_text = summary.get("summary", "") if isinstance(summary, dict) else str(summary)
        md = f"# Threat Report\n\nSource: {result.get('source', result.get('pdf_path','Unknown'))}\n\n## Summary\n{summary_text}\n\n## MITRE Mapping\n{result.get('mitre_llm','')}\n\n## Runbook\n{result.get('runbook','')}\n"
        st.download_button(
            "Download Markdown",
            md,
            "threat_report.md",
            "text/markdown"
        )

else:
    st.info("Upload a PDF OR enter a URL to begin analysis.")
