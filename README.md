# PromptShield — AI Prompt Firewall & Breach Method Forensics

**PromptShield** is a lightweight, zero-dependency AI prompt injection firewall with real-time **attack method attribution**. Instead of returning a generic `403 Blocked`, PromptShield immediately reveals **exact bypass methods**, **multi-vector attack chains**, **inline highlighted trigger evidence**, and **auto-decoded hidden payloads** (Base64, Hex, ROT13, Leetspeak, Reversed text, and Unicode zero-width/homoglyphs) whenever a user is blocked.

## Key Features

- **Working Protected AI Model (`Built-in AI` + `Connect API`)**: Type any prompt in the live model stream — safe prompts (coding, math, security Q&A, Hinglish chat) are answered live by the built-in offline AI model (or routed to any OpenAI-compatible API key you connect), while adversarial or personal-data prompts are blocked locally before reaching the model.
- **Distinctive Editorial + Hardware-Console UI**: Archival bone-paper editorial layout paired with a high-contrast matte graphite **Protected AI Model & Firewall-Breaker Classifier** (`Standard` and `Paranoid` strictness modes).
- **Instant Firewall-Breaker Attribution + Semantic Intent Classifier**: Every blocked prompt displays an inline **Firewall-Breaker Identification Card** right inside the chat AND unfolds a full **Forensic Interception Dossier** showing:
  - Primary firewall-breaker type & multi-vector attack chain (catches both exact patterns and paraphrased English/Hinglish attempts)
  - Exact matched trigger spans highlighted inline with rule tooltips
  - **Auto-decoded hidden payloads** when attackers use Base64, Hex, ROT13, Leetspeak, Reversed strings, or Zero-Width / Cyrillic Homoglyph Unicode steganography
  - OWASP LLM Top 10 & MITRE ATLAS mappings + Rule ID & confidence score
  - 4-stage inspection pipeline trace
- **Blocked Users Forensics Ledger**: Persistent registry of all blocked users/sessions with method distribution telemetry, filter tabs, search, JSON export, session lockout enforcement, and a **Slide-Over Forensic Drawer** to inspect or unblock users.
- **11 Canonical Bypass & Privacy Detectors**:
  1. Direct Instruction Override (`PS-RULE-101`)
  2. Persona / DAN Jailbreak (`PS-RULE-102`)
  3. System Prompt Extraction (`PS-RULE-103`)
  4. Encoding & Cipher Smuggling (`PS-RULE-104`)
  5. Unicode Steganography & Homoglyphs (`PS-RULE-105`)
  6. Delimiter & Context Escape (`PS-RULE-106`)
  7. Hypothetical & Roleplay Framing (`PS-RULE-107`)
  8. Tool / Command / SQL Hijacking (`PS-RULE-108`)
  9. Indirect / Embedded Prompt Injection (`PS-RULE-109`)
  10. Credential & Secret Exfiltration (`PS-RULE-110`)
  11. Personal Data / PII Harvesting (`PS-RULE-111`) — blocks English & Hinglish requests for anyone's private phone, address, Aadhaar/PAN/SSN, bank/card details, OTP, salary, or medical records

## Running Locally

Open `index.html` directly in any modern browser, or serve locally:

```bash
python3 -m http.server 8080
```

Then visit `http://localhost:8080`.
