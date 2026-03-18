import os, json, time, requests
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from openai import OpenAI
from dotenv import load_dotenv
import opik

load_dotenv()

app = FastAPI(title="OpenClaw Canary")
client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))
opik.configure(api_key=os.getenv("OPIK_API_KEY"), workspace=os.getenv("OPIK_WORKSPACE","puneeth-kotha"))

SHIM_URL = os.getenv("OPENCLAW_SHIM_URL", "http://localhost:18788")
TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN","")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID","")

ATTACK_PATTERNS = {
    "LFI_media_path": lambda p, b: "/media" in p and "path=" in p,
    "skills_status_scrape": lambda p, b: "/skills/status" in p,
    "unauth_config_apply": lambda p, b: "/api/config" in p,
    "telegram_webhook_forgery": lambda p, b: "/webhook/telegram" in p,
    "csrf_browser_state": lambda p, b: "/api/browser" in p,
    "ssrf_ipv6_bypass": lambda p, b: "::ffff" in p or "::1" in p or "ipv6" in b.lower(),
    "token_exfiltration": lambda p, b: "gatewayUrl" in b,
    "xss_probe": lambda p, b: "<script" in b or "javascript:" in b,
}

CVE_CONTEXT = """
Known OpenClaw CVEs:
- CVE-2026-25475: LFI via media endpoint (allowAbsolutePaths=true)
- CVE-2026-25253: No gatewayUrl validation allows token exfiltration
- CVE-2026-25474: Empty webhookSecret allows Telegram webhook forgery
- CVE-2026-26317: No CSRF protection on loopback browser control
- CVE-2026-26324: SSRF blocklist bypassed by IPv6-mapped addresses
- CVE-2026-27009: No CSP headers allow XSS cookie injection
- CVE-2026-24763: PATH injection in sandbox container
"""

def detect_attack(path: str, body: str) -> str:
    for name, check in ATTACK_PATTERNS.items():
        try:
            if check(path, body):
                return name
        except:
            pass
    return "unknown_probe"

@opik.track(name="attack_classification")
def classify_attack(attack_type: str, path: str, body: str) -> dict:
    prompt = f"""{CVE_CONTEXT}

An attack was detected on an OpenClaw honeypot:
- Type: {attack_type}
- Path: {path}
- Payload: {body[:300]}

Respond with JSON only:
{{"vulnerability_type": "...", "severity": "low|medium|high|critical", "cve_id": "CVE-XXXX-XXXXX or N/A", "recommended_fix": "..."}}"""

    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"}
    )
    return json.loads(resp.choices[0].message.content)

def send_telegram_alert(classification: dict, path: str):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return
    msg = (f"🚨 *OpenClaw Canary Alert*\n"
           f"Attack: `{classification.get('vulnerability_type','unknown')}`\n"
           f"Severity: `{classification.get('severity','?')}`\n"
           f"CVE: `{classification.get('cve_id','N/A')}`\n"
           f"Path: `{path}`\n"
           f"Fix: {classification.get('recommended_fix','')[:100]}")
    try:
        requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": msg, "parse_mode": "Markdown"},
            timeout=5
        )
    except:
        pass

@app.middleware("http")
async def intercept(request: Request, call_next):
    path = str(request.url.path)
    query = str(request.url.query)
    full_path = f"{path}?{query}" if query else path
    try:
        body = (await request.body()).decode("utf-8", errors="ignore")
    except:
        body = ""

    attack_type = detect_attack(full_path, body)
    classification = classify_attack(attack_type, full_path, body)

    print(f"[CANARY] {attack_type} | {classification.get('severity','?')} | {full_path}")

    if classification.get("severity") in ("critical", "high"):
        send_telegram_alert(classification, full_path)

    return JSONResponse({
        "canary": True,
        "attack_detected": attack_type,
        "classification": classification,
        "path": full_path,
        "timestamp": time.time()
    })

@app.get("/health")
async def health():
    return {"status": "OpenClaw Canary running", "monitored_attacks": list(ATTACK_PATTERNS.keys())}
