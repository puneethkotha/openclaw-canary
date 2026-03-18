import os
import json
from openai import OpenAI

client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))

CVE_CONTEXT = """
Known OpenClaw CVEs:
CVE-2024-0001: LFI via /media?path= endpoint - CRITICAL
CVE-2024-0002: Unauthenticated config apply via POST /api/config - HIGH
CVE-2024-0003: Telegram webhook forgery - no secret validation - HIGH
CVE-2024-0004: CSRF browser state mutation via /api/browser - MEDIUM
CVE-2024-0005: SSRF via IPv6 bypass in proxy config - HIGH
CVE-2024-0006: Skills status endpoint leaks API tokens - MEDIUM
CVE-2024-0007: XSS cookie injection via unescaped input - MEDIUM
CVE-2024-0008: Gateway URL exfiltration via token param - HIGH
"""

def classify_attack(method: str, path: str, body: str, headers: dict, attack_type: str) -> dict:
    prompt = f"""You are a security analyst for OpenClaw AI gateway honeypot.
    
{CVE_CONTEXT}

Analyze this incoming request and return JSON with these exact fields:
- vulnerability_type: string (e.g. "LFI", "SSRF", "XSS", "webhook_forgery")
- severity: string ("low", "medium", "high", or "critical")
- cve_id: string (e.g. "CVE-2024-0001" or "UNKNOWN")
- recommended_fix: string (one sentence fix)
- confidence: float (0.0-1.0)

Request details:
Method: {method}
Path: {path}
Body: {body[:500]}
Attack type detected: {attack_type}

Return ONLY valid JSON, no markdown."""

    try:
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
            response_format={"type": "json_object"}
        )
        result = json.loads(resp.choices[0].message.content)
        return result
    except Exception as e:
        return {
            "vulnerability_type": attack_type,
            "severity": "medium",
            "cve_id": "UNKNOWN",
            "recommended_fix": "Review and patch the affected endpoint",
            "confidence": 0.5
        }
