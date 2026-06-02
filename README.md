# privacy_llm_gateway

A production-quality, GDPR-aligned **privacy gateway** that sits between your application and any cloud LLM. It detects PII and sensitive data, replaces it with opaque placeholders before the prompt leaves your infrastructure, and safely rehydrates the response — ensuring raw personal data never touches an external API.

---

## Purpose

Cloud LLM APIs (OpenAI, Anthropic, etc.) process your prompt on remote servers. If the prompt contains personal data you may be in breach of GDPR Art. 5 (data minimisation), Art. 25 (privacy by design), and cross-border transfer rules.

`privacy_llm_gateway` implements **pseudonymisation** (GDPR Art. 4(5)) at the prompt level:

```
raw prompt  →  detect PII  →  replace with [PERSON_1], [EMAIL_1], …
           →  send sanitized prompt to cloud LLM
           →  receive response  →  rehydrate safe placeholders
           →  return final answer + redaction report + risk level
```

The placeholder ↔ original mapping is held **in memory only**, never serialised to logs or sent to the cloud.

---

## Threat model

| Threat | Mitigation |
|--------|-----------|
| Raw PII in cloud LLM prompt | Regex/NER/Presidio detection → replacement before API call |
| Secret / credential exposure | CRITICAL risk → cloud call blocked by default |
| PII in audit logs | Logger records only placeholder names, counts, and risk levels — never raw values |
| Secret rehydrated into final answer | `NEVER_REHYDRATE` category list prevents reinsertion of `SECRET`, `BANK_CARD`, `IBAN`, `HEALTH`, `CHILDREN`, `LEGAL`, `ID_NUMBER` |
| Mapping sent to cloud | Mapping object is never passed to cloud client |
| LLM prompt-injection via PII | Replaced values are opaque tokens; LLM never sees them |

**Not covered:** prompt injection in sanitized content, side-channel attacks, LLM memorisation of prior (pre-gateway) queries, or legal compliance in your jurisdiction.

---

## Installation

```bash
# Minimal (mock provider + regex detection only)
pip install .

# With OpenAI provider
pip install ".[openai]"

# With Anthropic provider
pip install ".[anthropic]"

# With spaCy NER layer
pip install ".[spacy]"
python -m spacy download en_core_web_sm

# With Microsoft Presidio layer
pip install ".[presidio]"

# Everything
pip install ".[all]"

# Development / tests
pip install ".[dev]"
```

Copy `.env.example` → `.env` and fill in your keys.

---

## Quick start

### Python API

```python
from privacy_llm_gateway import PrivacyLLMGateway, GatewayConfig

config = GatewayConfig(provider="openai")  # reads OPENAI_API_KEY from .env
gw = PrivacyLLMGateway(config)

result = gw.run("My name is Alice Smith, email alice@example.com. Summarise GDPR for me.")

print(result.final_answer)          # rehydrated answer
print(result.report.risk_level)     # HIGH
print(result.report.categories_detected)   # ['EMAIL', 'PERSON']
print(result.sanitized_prompt)      # "My name is [PERSON_1], email [EMAIL_1]. ..."
```

### CLI

```bash
# Dry run (no network call)
python -m privacy_llm_gateway "My email is alice@example.com" --provider mock --dry-run

# JSON output
python -m privacy_llm_gateway "alice@example.com" --provider mock --dry-run --json

# Real OpenAI call
python -m privacy_llm_gateway "My name is Bob, summarise GDPR" --provider openai

# Custom entity dictionaries
python -m privacy_llm_gateway "Acme Corp hired Alice" \
  --provider mock --dry-run \
  --custom-persons "Alice" --custom-orgs "Acme Corp"
```

---

## What gets detected

| Category | Examples |
|----------|---------|
| `PERSON` | Custom dict + spaCy/Presidio |
| `EMAIL` | `alice@example.com` |
| `PHONE` | `+44 7911 123456`, `555-867-5309` |
| `ADDRESS` | Street addresses, ZIP codes |
| `DOB` | `15/03/1990`, `1990-03-15` |
| `IBAN` | `GB29NWBK60161331926819` |
| `BANK_CARD` | Visa/MC/Amex card numbers |
| `ID_NUMBER` | SSN, passport, national ID |
| `USERNAME` | `username: alice_42` |
| `ORG` | Custom dict + spaCy |
| `PROJECT` | Custom dict |
| `URL_TOKEN` | URLs containing `token=`, `key=`, `auth=` |
| `SECRET` | API keys, passwords, bearer tokens, private keys, AWS key IDs |
| `FILE_PATH` | `/home/user/.ssh/id_rsa`, `C:\Users\Bob\...` |
| `HEALTH` | Diagnosis, patient ID, ICD codes |
| `LEGAL` | Case number, criminal record, subpoena |
| `FINANCIAL` | TIN, EIN, routing number, SWIFT |
| `CHILDREN` | Student ID, COPPA, minor's name |
| `LOCATION` | GPS coordinates, lat/lon |

---

## Risk levels and policy

| Level | Categories | Default cloud call |
|-------|-----------|-------------------|
| `CRITICAL` | SECRET, BANK_CARD, IBAN, HEALTH, LEGAL, CHILDREN, ID_NUMBER | **BLOCKED** |
| `HIGH` | PERSON, EMAIL, PHONE, ADDRESS, DOB, FINANCIAL, LOCATION | Allowed (sanitized) |
| `MEDIUM` | USERNAME, ORG, PROJECT, URL_TOKEN, FILE_PATH | Allowed (sanitized) |
| `LOW` | Nothing detected | Allowed |

Override `block_on_critical=False` in `GatewayConfig` to allow CRITICAL sends (not recommended).

---

## Safe rehydration

After the LLM responds, placeholders are substituted back. **The following categories are permanently suppressed** — their original values are never reinserted:

- `SECRET`, `BANK_CARD`, `IBAN`, `ID_NUMBER`, `HEALTH`, `CHILDREN`, `LEGAL`

The placeholder token (e.g. `[SECRET_1]`) appears in the final answer in place of the original.  
Suppressed placeholders are listed in `result.report.never_rehydrated`.

---

## Audit logging

Every request produces a structured NDJSON log line (stderr by default; `AUDIT_LOG_FILE` for file):

```json
{
  "ts": "2025-01-01T12:00:00+00:00",
  "request_id": "3fa85f64-...",
  "risk_level": "HIGH",
  "categories_detected": ["EMAIL", "PHONE"],
  "counts_by_category": {"EMAIL": 1, "PHONE": 1},
  "cloud_allowed": true,
  "provider": "openai",
  "latency_ms": 342.1,
  "dry_run": false,
  "placeholders_used": ["[EMAIL_1]", "[PHONE_1]"],
  "never_rehydrated": [],
  "error": null
}
```

**No raw PII ever appears in the log.**

---

## Optional detection layers

| Layer | Requirement | Env flag |
|-------|------------|---------|
| Regex (always active) | built-in | — |
| spaCy NER | `pip install spacy && python -m spacy download en_core_web_sm` | `USE_SPACY=true` |
| Microsoft Presidio | `pip install ".[presidio]"` | `USE_PRESIDIO=true` |
| Custom dictionaries | `GatewayConfig(custom_persons=[...])` | — |

---

## Running tests

```bash
pip install ".[dev]"
pytest -v
```

---

## Limitations

1. **Regex false negatives**: Unusual name/address formats, non-English locales, and obfuscated secrets may not be caught without spaCy/Presidio.
2. **Context blindness**: The gateway operates at the string level; it cannot understand semantic context (e.g. "call my friend" won't catch an unformatted phone number).
3. **LLM can still infer**: If enough non-PII context is included, a powerful LLM might infer the identity of a redacted person.
4. **In-memory mapping only**: By default the mapping is request-scoped. Multi-turn conversations need external mapping persistence (see `MAPPING_FILE`).
5. **Not a legal compliance tool**: This package implements technical pseudonymisation measures aligned with GDPR principles (Art. 4(5), Art. 25). It **does not guarantee legal compliance** in any jurisdiction. Consult a data-protection expert for regulatory advice.
6. **Provider trust**: Your sanitized prompt is still sent to a third-party LLM. Residual inference risk remains — minimise prompt context beyond what is necessary.
