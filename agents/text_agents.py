# agents/text_agents.py
import os
import logging
from dotenv import load_dotenv
load_dotenv()
log = logging.getLogger("TextAgent")
log.setLevel(logging.INFO)

try:
    from autogen import ConversableAgent
    AUTOGEN = True
except Exception:
    AUTOGEN = False

from openai import OpenAI
client = OpenAI()
MODEL = os.getenv("MODEL_NAME", "gpt-4o-mini")

SYSTEM_PROMPT = (
    "You are a security analyst. Extract IOCs (IPs, domains, hashes), identify TTPs, "
    "and summarize remediation steps. If you require a tool (pdf extraction, mapping), "
    "return a JSON object exactly like: {\"tool\":\"<tool_name>\", \"args\":{...}}"
)

class TextAgent:
    def __init__(self):
        self.system = SYSTEM_PROMPT
        if AUTOGEN:
            try:
                self.agent = ConversableAgent(name="text_agent", system_message=self.system)
            except TypeError:
                self.agent = ConversableAgent(name="text_agent")
                try:
                    self.agent.send_message(self.system)
                except Exception:
                    pass
        else:
            self.agent = None

    def ask(self, prompt: str, max_tokens: int = 800):
        if AUTOGEN and self.agent:
            return self.agent.send_message(prompt)
        # fallback to OpenAI client
        messages = [{"role":"system","content":self.system},{"role":"user","content":prompt}]
        resp = client.chat.completions.create(model=MODEL, messages=messages, max_tokens=max_tokens, temperature=0.2)
        return resp.choices[0].message["content"].strip()
