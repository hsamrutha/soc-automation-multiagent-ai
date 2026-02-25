# agents/coordinator_agents.py
"""
Coordinator that offers both:
 - run_pdf_pipeline(pdf_path)
 - run_fetch_and_map(url)

Uses ConversableAgent when autogen is installed, otherwise falls back to OpenAI client.
Also implements a small tool-call protocol so agents can request local tools.
Sends an email alert after each completed pipeline run (configurable via ALERT_EMAIL env var).
"""
import os
import logging
from dotenv import load_dotenv
load_dotenv()
log = logging.getLogger("Coordinator")
log.setLevel(logging.INFO)

# Tools
from tools.pdf_reader import extract_text_from_pdf
from tools.web_scraper import fetch_and_extract_text
from tools.mitre_mapper import map_text_to_mitre
# email alert helper (user must supply credentials in tools/alerts.py)
from tools.alerts import send_email

import json
import time
import re

# Try AutoGen
try:
    from autogen import ConversableAgent
    AUTOGEN = True
    log.info("autogen present — using ConversableAgent")
except Exception:
    AUTOGEN = False
    log.info("autogen not present — running fallback agents")

# New OpenAI client fallback
from openai import OpenAI
client = OpenAI()
MODEL = os.getenv("MODEL_NAME", "gpt-4o-mini")


def try_parse_tool_call(text: str):
    """Try to find a JSON object with 'tool' key inside the agent output."""
    if not text or not isinstance(text, str):
        return None
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None
    try:
        candidate = text[start:end+1]
        parsed = json.loads(candidate)
        if isinstance(parsed, dict) and "tool" in parsed:
            return parsed
    except Exception:
        return None
    return None


def _extract_assistant_text_from_resp(resp):
    """
    Robust extractor for OpenAI client responses.
    Handles multiple response shapes (object with .message.content, dict-like, etc.)
    """
    try:
        # try object-style: resp.choices[0].message.content
        msg = resp.choices[0].message
        if hasattr(msg, "content"):
            return msg.content or ""
        if isinstance(msg, dict) and "content" in msg:
            return msg["content"] or ""
    except Exception:
        pass
    try:
        # dict-style fallback
        return resp["choices"][0]["message"]["content"] or ""
    except Exception:
        pass
    # last resort
    return str(resp) or ""


def extract_iocs_and_ttps_from_text(text: str):
    """
    Best-effort extraction of:
      - IP addresses
      - Domains
      - Hash-like hex strings (common lengths: 32,40,64)
      - MITRE IDs (T####)
      - TTP keywords (phishing, ransomware, lateral movement, exfiltration, etc.)
      - Remediation suggestions (lines under headings heuristically)
    Returns a dict with keys: ips, domains, hashes, ttps, remediation_suggestions
    """
    if not text:
        return {"ips": [], "domains": [], "hashes": [], "ttps": [], "remediation_suggestions": []}

    ips = set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text))
    # simple sanity: drop addresses with octet > 255 (best effort)
    def valid_ip(ip):
        try:
            parts = [int(p) for p in ip.split('.')]
            return all(0 <= p <= 255 for p in parts)
        except Exception:
            return False
    ips = [ip for ip in ips if valid_ip(ip)]

    # domain regex (approximate)
    domains = set(re.findall(r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b', text, flags=re.IGNORECASE))

    # hashes: common lengths (32=MD5,40=SHA1,64=SHA256) and generic hex sequences
    hashes = set()
    for m in re.findall(r'\b[a-fA-F0-9]{32,128}\b', text):
        if len(m) in (32, 40, 64, 96, 128):
            hashes.add(m)

    # MITRE TIDs
    t_ids = set(re.findall(r'\bT\d{4}\b', text, flags=re.IGNORECASE))

    # TTP keywords (common words/phrases). expand list as needed.
    ttp_keywords = []
    kws = ["phishing", "credential dumping", "lateral movement", "data exfiltration",
           "ransomware", "malware", "command and control", "c2", "persistence",
           "privilege escalation", "remote services", "exploitation", "obfuscation", "brute force"]
    lower_text = text.lower()
    for k in kws:
        if k in lower_text:
            ttp_keywords.append(k)

    # Heuristic parsing for headings: find lines under common headings
    remediation_suggestions = []
    lines = text.splitlines()
    # Normalize headings for detection
    headings = {i: lines[i].strip() for i in range(len(lines))}
    # find 'Remediation' or 'Remediation Recommendations' or 'Runbook' headings
    rem_indices = []
    for idx, ln in headings.items():
        lnl = ln.lower()
        if lnl.startswith("remediation") or lnl.startswith("remediation recommendations") or lnl.startswith("runbook") or lnl.startswith("remediation suggestions"):
            rem_indices.append(idx)
    # Collect lines after first remediation heading until next empty line or next heading (line ending with ':')
    if rem_indices:
        start = rem_indices[0] + 1
        for i in range(start, min(start + 200, len(lines))):
            li = lines[i].strip()
            if not li:
                # break at empty line after we've collected some suggestions
                if remediation_suggestions:
                    break
                else:
                    continue
            # stop if next heading detected
            if re.match(r'^[A-Za-z0-9][A-Za-z0-9\s\-]{0,60}:$', li):
                break
            # strip leading list markers
            li = re.sub(r'^[\-\*\•\d\.\)\s]+', '', li)
            remediation_suggestions.append(li)
    # fallback: try to capture bullet lines that look like actionable suggestions anywhere
    if not remediation_suggestions:
        for li in lines:
            if li.strip().lower().startswith(('-', '*')) or li.strip().startswith('Step'):
                cleaned = re.sub(r'^[\-\*\•\d\.\)\s]+', '', li.strip())
                # short heuristics to avoid capturing irrelevant bullets
                if len(cleaned) > 10 and len(cleaned) < 200:
                    remediation_suggestions.append(cleaned)
        # dedupe and keep up to 10
        remediation_suggestions = list(dict.fromkeys(remediation_suggestions))[:10]

    return {
        "ips": sorted(ips),
        "domains": sorted(domains),
        "hashes": sorted(hashes),
        "ttps": sorted(list(t_ids) + ttp_keywords),
        "remediation_suggestions": remediation_suggestions
    }


class AgentWrapper:
    """Wraps ConversableAgent (autogen) or falls back to using the OpenAI client directly."""
    def __init__(self, name: str, system_message: str):
        self.name = name
        self.system = system_message
        self.raw = None
        if AUTOGEN:
            try:
                # preferred constructor
                self.raw = ConversableAgent(name=name, system_message=system_message)
            except TypeError:
                try:
                    self.raw = ConversableAgent(name=name, system_prompt=system_message)
                except Exception:
                    # last resort: create with name and send system as first message if possible
                    self.raw = ConversableAgent(name=name)
                    try:
                        if hasattr(self.raw, "send_message"):
                            self.raw.send_message(system_message)
                    except Exception:
                        pass

    def ask(self, prompt: str, max_tokens: int = 800):
        # If we have an autogen ConversableAgent instance, try its send_message (or send)
        if AUTOGEN and self.raw:
            for method_name in ("send_message", "send", "chat", "send_text"):
                if hasattr(self.raw, method_name):
                    method = getattr(self.raw, method_name)
                    try:
                        return method(prompt)
                    except TypeError:
                        # if method expects different args, try one more time with dict
                        try:
                            return method({"role": "user", "content": prompt})
                        except Exception:
                            pass
        # Fallback: call OpenAI client directly and extract content robustly
        messages = [
            {"role": "system", "content": self.system},
            {"role": "user", "content": prompt}
        ]
        resp = client.chat.completions.create(
            model=MODEL, messages=messages, max_tokens=max_tokens, temperature=0.2
        )
        text = _extract_assistant_text_from_resp(resp)
        return text.strip()


class CoordinatorAgent:
    def __init__(self):
        # create agents
        self.coord = AgentWrapper("coordinator", "You are a coordinator agent. Use the tool-call protocol if you need tools.")
        self.text_agent = AgentWrapper("text_agent", "You are a security text analyst. When you need a tool, return JSON: {\"tool\":\"<name>\",\"args\":{...}}")
        self.code_agent = AgentWrapper("code_agent", "You are a code assistant: provide safe, non-destructive remediation steps; use the tool-call protocol if needed.")
        self.threat_agent = AgentWrapper("threat_agent", "You are a threat analyst: map findings to MITRE ATT&CK and provide confidence; use the tool-call protocol for lookups.")

        # register supported local tools
        self.supported_tools = {
            "extract_pdf": self._tool_extract_pdf,
            "fetch_url": self._tool_fetch_url,
            "map_mitre": self._tool_map_mitre
        }

    # ---------- Tools ----------
    def _tool_extract_pdf(self, args: dict):
        path = args.get("path") or args.get("pdf_path")
        if not path:
            return {"error": "missing 'path' argument"}
        text = extract_text_from_pdf(path)
        return {"text": text}

    def _tool_fetch_url(self, args: dict):
        url = args.get("url")
        if not url:
            return {"error": "missing 'url' argument"}
        text = fetch_and_extract_text(url)
        return {"text": text}

    def _tool_map_mitre(self, args: dict):
        text = args.get("text", "")
        top_n = int(args.get("top_n", 5))
        mapping = map_text_to_mitre(text, top_n=top_n)
        return {"mapping": mapping}

    def execute_tool_request(self, tool_request: dict):
        tool_name = tool_request.get("tool")
        args = tool_request.get("args", {}) if isinstance(tool_request.get("args", {}), dict) else {}
        func = self.supported_tools.get(tool_name)
        if not func:
            return {"error": f"unsupported tool '{tool_name}'"}
        try:
            return func(args)
        except Exception as e:
            return {"error": str(e)}

    # ---------- Workflows ----------
    def run_pdf_pipeline(self, pdf_path: str):
        """Full PDF pipeline: extract -> summarize (plain text) -> map MITRE -> runbook (plain text)"""
        # 1) Ask text_agent to request tool extract_pdf (agent may or may not comply)
        extract_prompt = (
            "Please request the tool 'extract_pdf' to load the report. "
            "Return a JSON object exactly like: {\"tool\":\"extract_pdf\",\"args\":{\"path\":\"<ABS_PATH>\"}}"
        )
        resp1 = self.text_agent.ask(extract_prompt)
        tool_req = try_parse_tool_call(resp1)
        if not tool_req:
            # if agent didn't request a tool, call it ourselves
            tool_req = {"tool": "extract_pdf", "args": {"path": pdf_path}}

        # Ensure absolute path
        tool_req["args"]["path"] = os.path.abspath(pdf_path)
        tool_result = self.execute_tool_request(tool_req)
        text_content = tool_result.get("text", "")

        # 2) Summarize and extract IOCs using text_agent — request plain text (not JSON)
        summarize_prompt = (
            "Summarize the following report in simple human-readable text. "
            "DO NOT return JSON. DO NOT use code blocks. Use clear headings and short paragraphs.\n\n"
            "Headings to include (exact text):\n"
            "Executive Summary\n"
            "Indicators of Compromise\n"
            "TTPs\n"
            "Remediation Recommendations\n\n"
            f"REPORT_TEXT:\n\n{text_content[:20000]}"
        )
        raw_summary = self.text_agent.ask(summarize_prompt)

        # raw_summary is plain text; prepare a minimal summary structure for downstream use
        summary_text = raw_summary or ""
        ioc_extract = extract_iocs_and_ttps_from_text(summary_text)
        summary_json = {
            "summary": summary_text,
            "indicators_of_compromise": {
                "ips": ioc_extract.get("ips", []),
                "domains": ioc_extract.get("domains", []),
                "hashes": ioc_extract.get("hashes", [])
            },
            "ttps": ioc_extract.get("ttps", []),
            "remediation_suggestions": ioc_extract.get("remediation_suggestions", [])
        }

        # 3) Local MITRE mapping via tool (map_text_to_mitre expects text)
        map_tool_req = {"tool": "map_mitre", "args": {"text": summary_text, "top_n": 8}}
        map_result = self.execute_tool_request(map_tool_req)
        mitre_local = map_result.get("mapping", [])

        # 4) Ask threat_agent for detailed mapping (request plain text mapping)
        detailed_map_prompt = (
            "Given this summary, write a plain-text MITRE ATT&CK mapping. "
            "Do NOT return JSON. Do NOT use code blocks. For each technique, include the technique ID, a short description, "
            "and a confidence (High/Medium/Low). Use human-readable sentences or short bullet lines.\n\n"
            f"SUMMARY:\n{summary_text}\n\n"
            f"LOCAL_MAPPING:\n{json.dumps(mitre_local, indent=2)}"
        )
        mitre_llm = self.threat_agent.ask(detailed_map_prompt)

        # 5) Create remediation runbook via code_agent (request plain text runbook, not code blocks)
        runbook_prompt = (
            "Create a concise remediation runbook in plain text. "
            "Do NOT include fenced code blocks or JSON. Provide ordered steps (Step 1, Step 2, ...) "
            "and short actionable descriptions. If a command is necessary, describe it in words but do not wrap it in code blocks.\n\n"
            f"SUMMARY:\n{summary_text}\n\n"
            f"MITRE_MAPPING:\n{mitre_llm}"
        )
        runbook = self.code_agent.ask(runbook_prompt)

        out = {
            "pdf_path": os.path.abspath(pdf_path),
            "summary": summary_json,
            "mitre_local": mitre_local,
            "mitre_llm": mitre_llm,
            "runbook": runbook
        }

        # save
        out_dir = os.path.join(os.getcwd(), "data", "pdf_pipeline_results")
        os.makedirs(out_dir, exist_ok=True)
        ts = int(time.time())
        out_path = os.path.join(out_dir, f"report_{ts}.json")
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2, ensure_ascii=False)

        # send email alert (use ALERT_EMAIL env var or fallback)
        alert_to = os.getenv("ALERT_EMAIL", "your_email@gmail.com")
        try:
            send_email(
                subject="Threat Report (PDF) Completed",
                body=f"PDF report processed: {os.path.abspath(pdf_path)}\n\nSummary (trimmed):\n{summary_text[:800]}",
                to=alert_to
            )
        except Exception as e:
            log.warning(f"Failed to send email alert: {e}")

        return out

    def run_fetch_and_map(self, url: str):
        """Fetch a URL, summarize content (plain text), perform local MITRE mapping and LLM mapping."""
        # 1) Try to have text_agent request fetch_url tool
        fetch_prompt = (
            "If you want me to fetch a URL, return a JSON tool request: "
            "{\"tool\":\"fetch_url\",\"args\":{\"url\":\"<URL>\"}}. Otherwise, respond normally."
        )
        resp1 = self.text_agent.ask(fetch_prompt)
        tool_req = try_parse_tool_call(resp1)
        if not tool_req:
            tool_req = {"tool": "fetch_url", "args": {"url": url}}

        tool_req["args"]["url"] = url
        tool_result = self.execute_tool_request(tool_req)
        text_content = tool_result.get("text", "")

        # 2) Summarize / extract IOCs (request plain text, not JSON)
        summarize_prompt = (
            "Summarize this web content in simple human-readable text. "
            "DO NOT return JSON. DO NOT use code blocks. Use clear headings:\n"
            "Executive Summary\n"
            "Indicators of Compromise\n"
            "TTPs\n"
            "Remediation Recommendations\n\n"
            f"WEB_CONTENT:\n\n{text_content[:20000]}"
        )
        raw_summary = self.text_agent.ask(summarize_prompt)

        # raw_summary is plain text
        summary_text = raw_summary or ""
        ioc_extract = extract_iocs_and_ttps_from_text(summary_text)
        summary_json = {
            "summary": summary_text,
            "indicators_of_compromise": {
                "ips": ioc_extract.get("ips", []),
                "domains": ioc_extract.get("domains", []),
                "hashes": ioc_extract.get("hashes", [])
            },
            "ttps": ioc_extract.get("ttps", []),
            "remediation_suggestions": ioc_extract.get("remediation_suggestions", [])
        }

        # 3) Local MITRE mapping
        mitre_local = map_text_to_mitre(summary_text, top_n=8)

        # 4) LLM-based mapping (plain text)
        detailed_map_prompt = (
            "Map the following summary to MITRE ATT&CK techniques in plain text with confidences. "
            "Do NOT return JSON. Do NOT use code blocks. Provide human-readable lines like:\n"
            "T1566 - Phishing (High): evidence sentence...\n\n"
            f"{summary_text}\n\nLOCAL_MAPPING:\n{json.dumps(mitre_local, indent=2)}"
        )
        mitre_llm = self.threat_agent.ask(detailed_map_prompt)

        # send email alert (use ALERT_EMAIL env var or fallback)
        alert_to = os.getenv("ALERT_EMAIL", "your_email@gmail.com")
        try:
            send_email(
                subject="Threat Report (URL) Completed",
                body=f"URL processed: {url}\n\nSummary (trimmed):\n{summary_text[:800]}",
                to=alert_to
            )
        except Exception as e:
            log.warning(f"Failed to send email alert: {e}")

        return {"summary": summary_json, "mitre_local": mitre_local, "mitre_llm": mitre_llm, "source": url}
