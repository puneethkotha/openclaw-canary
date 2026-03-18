import os
import requests

TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

def send_alert(attack_data: dict, llm_verdict: dict):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        print("[TELEGRAM] Token or chat_id not set, skipping alert")
        return False
    
    severity = llm_verdict.get("severity", "unknown")
    if severity not in ("critical", "high"):
        return False
    
    emoji = "🚨" if severity == "critical" else "⚠️"
    msg = (
        f"{emoji} *OpenClaw Canary Alert*
"
        f"Severity: *{severity.upper()}*
"
        f"Attack:  
"
        f"CVE:  
"
        f"Path:  
"
        f"IP:  
"
        f"Fix: _{llm_verdict.get('recommended_fix', 'N/A')}_"
    )
    
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
        resp = requests.post(url, json={
            "chat_id": TELEGRAM_CHAT_ID,
            "text": msg,
            "parse_mode": "Markdown"
        }, timeout=5)
        if resp.status_code == 200:
            print(f"[TELEGRAM] Alert sent for {severity} attack")
            return True
        else:
            print(f"[TELEGRAM] Failed: {resp.text}")
    except Exception as e:
        print(f"[TELEGRAM] Error: {e}")
    return False
