# agents/threat_agent.py
import os
import logging
from dotenv import load_dotenv
load_dotenv()
log = logging.getLogger("ThreatAgent")
log.setLevel(logging.INFO)

try:
    from autogen import ConversableAgent
    AUTOGEN = True
except Exception:
    AUTOGEN = False

from openai import OpenAI
client = OpenAI()
MODEL = os.getenv("MODEL_NAME", "gpt-4o-mini")

SYSTEM_PROMPT = ("You are a threat intelligence analyst. Map findings to MITRE ATT&CK and provide a confidence level and brief evidence for each mapping. "
                 "If you want the coordinator to do a local MITRE lookup use the tool-call protocol.")

class ThreatAgent:
    def __init__(self):
        self.system = SYSTEM_PROMPT
        if AUTOGEN:
            try:
                self.agent = ConversableAgent(name="threat_agent", system_message=self.system)
            except TypeError:
                self.agent = ConversableAgent(name="threat_agent")
                try:
                    self.agent.send_message(self.system)
                except Exception:
                    pass
        else:
            self.agent = None

    def ask(self, prompt: str, max_tokens: int = 800):
        if AUTOGEN and self.agent:
            return self.agent.send_message(prompt)
        messages = [{"role":"system","content":self.system},{"role":"user","content":prompt}]
        resp = client.chat.completions.create(model=MODEL, messages=messages, max_tokens=max_tokens, temperature=0.2)
        return resp.choices[0].message["content"].strip()
