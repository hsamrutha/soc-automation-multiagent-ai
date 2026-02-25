# soc-automation-multiagent-ai

AI-Powered SOC Automation System using AutoGen and Hybrid MITRE ATT&CK Mapping

Overview
This project implements a multi-agent AI-driven Security Operations Center (SOC) automation system that processes threat intelligence reports (PDF or web sources), extracts Indicators of Compromise (IOCs), performs hybrid MITRE ATT&CK mapping, generates remediation runbooks, and produces automated incident reports.

The system simulates an end-to-end SOC workflow using AutoGen Conversable Agents combined with deterministic local security tools.

Architecture

The system is orchestrated by a CoordinatorAgent that manages multiple specialized agents:

- Text Agent – Summarizes reports and extracts structured security insights
- Threat Agent – Maps findings to MITRE ATT&CK techniques
- Code Agent – Generates remediation runbooks
- Coordinator Agent – Orchestrates workflow and tool execution

Agents can request local tools using a custom JSON-based tool-call protocol.

Key Features

- Multi-agent orchestration using AutoGen ConversableAgent (with fallback to OpenAI API)
- Custom tool-execution protocol for deterministic operations
- PDF ingestion and web content scraping
- IOC extraction (IP addresses, domains, hashes, MITRE IDs)
- Hybrid MITRE ATT&CK mapping:

Rule-based keyword scoring
LLM-based contextual mapping with confidence levels
- Automated remediation runbook generation
- Markdown-to-PDF incident report generation
- Email alerting after pipeline completion

Workflow

PDF Pipeline:

1. Extract text from PDF
2. Generate structured summary
3. Extract IOCs and TTPs
4. Perform local MITRE keyword mapping
5. Perform LLM-based MITRE reasoning
6. Generate remediation runbook
7. Save structured JSON output
8. Generate Markdown + PDF report
9. Send alert email

Web Pipeline:

1. Fetch and extract web content
2. Summarize and extract security insights
3. Perform hybrid MITRE mapping
4. Send alert email

Tech Stack

- Python
- AutoGen (ConversableAgent)
- OpenAI API
- Pandas (for structured data handling where applicable)
- Regex-based IOC extraction
- Pandoc (Markdown → PDF conversion)
- dotenv for environment management

project Structure

ai-soc-automation-autogen/
│
├── actions/
│   └── agent_actions.py              # Defines SOC workflow scenarios
│
├── agents/
│   └── coordinator_agents.py         # Multi-agent orchestration + tool protocol
│
├── scripts/
│   └── generate_clean_report.py      # Converts JSON output → Markdown → PDF
│
├── tools/
│   ├── mitre_mapper.py               # Rule-based MITRE ATT&CK keyword mapping
│   ├── pdf_reader.py                 # Extracts text from PDF reports
│   ├── web_scraper.py                # Fetches and parses web threat reports
│   ├── alerts.py                     # Email alert integration
│
├── data/
│   ├── mitre_attack.json             # Local MITRE ATT&CK technique database
│   ├── samples/
│   │   └── sample_report.pdf         # Example input PDF
│   └── pdf_pipeline_results/         # Generated pipeline outputs (gitignored)
│
├── run_agents.py                     # Main entry point (orchestrator)
├── requirements.txt                  # Project dependencies
├── .env.example                      # Example environment variables
└── README.md                         # Project documentation

Hybrid MITRE Mapping Approach

This project combines two complementary approaches:

- Local Rule-Based Mapping
   Uses keyword frequency scoring against a structured MITRE ATT&CK JSON database.
- LLM-Based Contextual Mapping
   Uses a threat analysis agent to map findings to techniques with confidence scoring.

This hybrid design improves reliability while maintaining contextual reasoning capability.

How to Run

1. Clone the repository
2. Create a virtual environment
3. Install dependencies:

               pip install -r requirements.txt

4. Create a .env file:

OPENAI_API_KEY=your_key_here
MODEL_NAME=gpt-4o-mini
ALERT_EMAIL=your_email_here

5. Run:

            python run_agents.py

Sample outputs are generated in:
data/pdf_pipeline_results/

This project demonstrates:

- Multi-agent system design
- Tool-augmented LLM architecture
- Hybrid AI + deterministic security logic
- SOC workflow automation simulation
- Secure environment configuration practices

Future Improvements

- Real-time firewall log ingestion
- Statistical anomaly detection
- Memory-enabled autonomous agent collaboration
- Vector-based semantic MITRE mapping
- Dashboard integration for SOC monitoring
