# scripts/generate_clean_report.py
import glob, json, os, datetime, subprocess

DATA_DIR = os.path.join(os.getcwd(), "data", "pdf_pipeline_results")
out_md = os.path.join(os.getcwd(), "data", "latest_report.md")
out_pdf = os.path.join(os.getcwd(), "data", "latest_report.pdf")

def load_latest_json():
    files = sorted(glob.glob(os.path.join(DATA_DIR, "report_*.json")))
    if not files:
        raise FileNotFoundError("No report JSONs found in " + DATA_DIR)
    return json.load(open(files[-1], "r", encoding="utf-8")), files[-1]

def dump_markdown(data, md_path):
    # Build markdown from data
    summary = data.get("summary", {})
    mitre_local = data.get("mitre_local", [])
    mitre_llm = data.get("mitre_llm", "")
    runbook = data.get("runbook", "")
    pdf_path = data.get("pdf_path", "")

    md = []
    md.append(f"# Threat Intelligence Report\n")
    md.append(f"**Source:** {pdf_path}\n")
    md.append(f"**Generated:** {datetime.datetime.now().isoformat()}\n\n")
    md.append("## Executive Summary\n")
    md.append(summary.get("summary","No summary available") + "\n\n")

    md.append("## Indicators of Compromise (IOCs)\n")
    iocs = summary.get("indicators_of_compromise", {})
    for k in ("ips","domains","hashes"):
        md.append(f"### {k.upper()}\n")
        for v in iocs.get(k,[]):
            md.append(f"- {v}\n")
        if not iocs.get(k):
            md.append("- None\n")
        md.append("\n")

    md.append("## TTPs\n")
    for t in summary.get("ttps", []):
        md.append(f"- {t}\n")
    md.append("\n")

    md.append("## MITRE Mapping (LLM)\n")
    md.append(mitre_llm + "\n\n")

    md.append("## Runbook\n")
    md.append(runbook + "\n")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md))
    print("Wrote Markdown:", md_path)

def try_convert_pdf(md_path, pdf_path):
    # Try pandoc (must be installed in system)
    try:
        subprocess.run(["pandoc", md_path, "-o", pdf_path], check=True)
        print("Wrote PDF:", pdf_path)
    except Exception as e:
        print("Pandoc PDF conversion failed (or pandoc not installed):", e)

if __name__ == "__main__":
    data, src = load_latest_json()
    print("Loaded:", src)
    dump_markdown(data, out_md)
    # try to convert to PDF (optional)
    try_convert_pdf(out_md, out_pdf)
