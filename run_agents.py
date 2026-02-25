# run_agents.py
from dotenv import load_dotenv
load_dotenv()

import os
import logging
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("run_agents")

from agents.coordinator_agents import CoordinatorAgent

def main():
    logger.info("Starting orchestrator")
    coord = CoordinatorAgent()

    # Example: run PDF pipeline if a PDF exists in data/samples/
    sample_pdf = os.path.join(os.getcwd(), "data", "samples", "sample_report.pdf")
    if os.path.exists(sample_pdf):
        out = coord.run_pdf_pipeline(sample_pdf)
        print("=== PDF PIPELINE OUTPUT ===")
        print(out)
    else:
        # fallback: run fetch-and-map
        url = "https://www.cisa.gov/uscert/ncas/alerts"
        out = coord.run_fetch_and_map(url)
        print("=== WEB FETCH OUTPUT ===")
        print(out)
    sample_pdf = os.path.join(os.getcwd(), "data", "samples", "sample_report.pdf")
    out = coord.run_pdf_pipeline(sample_pdf)
    print("=== PDF PIPELINE OUTPUT ===")
    print(out)

if __name__ == "__main__":
    main()
