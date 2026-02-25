# actions/agent_actions.py
"""
Defines simple scenarios as lists of steps. Each step is a function name (string) or a description
that run_agents.py or coordinator can interpret. This repo's real file likely uses a more complex schema.
"""
SCENARIOS = {
    "summarize_pdf": {
        "description": "Summarize a PDF and map to MITRE",
        "steps": ["extract_pdf", "text_summary", "mitre_map", "runbook"]
    },
    "fetch_and_map": {
        "description": "Fetch URL, summarize and map",
        "steps": ["fetch_url", "text_summary", "mitre_map"]
    }
}
