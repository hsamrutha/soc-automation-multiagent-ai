# tools/alerts.py
import os
import smtplib
from email.message import EmailMessage

SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", 587))
SMTP_USER = os.getenv("SMTP_USER")            # your_email@gmail.com
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")    # app password (recommended)

def send_email(subject: str, body: str, to: str):
    """Send a simple email. Requires SMTP_USER and SMTP_PASSWORD env vars to be set."""
    if not SMTP_USER or not SMTP_PASSWORD:
        # safe fallback: do nothing but log — prevents the app from crashing
        print("Email send skipped: SMTP_USER or SMTP_PASSWORD not set.")
        return

    msg = EmailMessage()
    msg["From"] = SMTP_USER
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.ehlo()
            smtp.login(SMTP_USER, SMTP_PASSWORD)
            smtp.send_message(msg)
        print("Email sent to", to)
    except Exception as e:
        # don't crash the app — print a helpful message
        print("Failed to send email alert:", e)
