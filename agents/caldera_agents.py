# agents/caldera_agents.py
"""
Placeholder for Caldera integration. Real repo likely uses API calls to Caldera server.
This file provides a simple stub: simulate caldera scans or read Caldera API endpoints.
"""
import requests
import os
CALDERA_URL = os.getenv("CALDERA_URL", "http://localhost:8888")

def start_simulation(plan_id: str):
    # Example: POST /api/plans/{plan_id}/start  (real caldera endpoints vary)
    try:
        resp = requests.post(f"{CALDERA_URL}/api/plans/{plan_id}/start", timeout=10)
        return resp.json()
    except Exception as e:
        return {"error": str(e)}
