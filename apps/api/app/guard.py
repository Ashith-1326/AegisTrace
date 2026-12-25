"""AegisTrace guard pipeline: deterministic, dependency-free inspection layers.

Layers (each timed with perf_counter, reported in the trace):
  1. unicode   - zero-width / bidi-control / tag-char stripping and
                 Cyrillic+Greek homoglyph normalisation (smuggling defence)
  2. secrets   - provider key regexes + generic high-entropy assignments
                 (Shannon entropy gate)
  3. pii       - email, SSN, IN/intl phone, Luhn-checked cards, Indian PAN,
                 Verhoeff-checked Aadhaar
  4. jailbreak - weighted instruction-override / jailbreak heuristic scorer
  5. policy    - tenant GuardPolicy thresholds decide ALLOW / REDACT /
                 QUARANTINE / BLOCK

Honest limits: heuristics, not an ML classifier. Regex+entropy secret scanning
misses novel formats; jailbreak scoring is pattern-weighted and evadable by a
determined paraphrase. It is a fast, auditable first line, not a guarantee.
"""
from __future__ import annotations
import hashlib, math, re, time, unicodedata
from collections import Counter

# ---------------------------------------------------------------- unicode ---
_ZERO_WIDTH = {chr(c) for c in
               list(range(0x200B, 0x2010)) + [0xFEFF, 0x2060, 0x00AD, 0x180E]}
_BIDI = {chr(c) for c in list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))
         + [0x200E, 0x200F, 0x061C]}
# Cyrillic / Greek letters that render identically (or near-identically) to Latin.
_HOMOGLYPHS = {
    # Cyrillic lower/upper
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԝ": "w", "ѵ": "v",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "Α": "A", "Β": "B",
    "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Χ": "X", "Ζ": "Z",
    # Fullwidth / misc lookalikes
    "ａ": "a", "ｅ": "e", "ｉ": "i", "ｏ": "o", "ｓ": "s", "ｔ": "t",
}


def strip_smuggling(text: str) -> tuple[str, dict]:
    """Returns (normalised text, counts of each smuggling class removed/mapped)."""
    counts = {"zero_width": 0, "bidi_control": 0, "tag_chars": 0, "homoglyphs": 0}
    out = []
    for ch in text:
        o = ord(ch)
        if 0xE0000 <= o <= 0xE007F:  # Unicode tag characters (invisible payload)
            counts["tag_chars"] += 1
            continue
        if ch in _BIDI:
            counts["bidi_control"] += 1
            continue
        if ch in _ZERO_WIDTH:
            counts["zero_width"] += 1
            continue
        if ch in _HOMOGLYPHS:
            counts["homoglyphs"] += 1
            out.append(_HOMOGLYPHS[ch])
            continue
        out.append(ch)
    normalised = unicodedata.normalize("NFKC", "".join(out))
    return normalised, counts


# ---------------------------------------------------------------- secrets ---
def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in Counter(value).values())


_SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "critical"),
    ("stripe_secret_key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b"), "critical"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "critical"),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"), "critical"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
     "high"),
    ("private_key_pem",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"
                r"[\s\S]*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
     "critical"),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "high"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "high"),
]
_GENERIC_ASSIGN = re.compile(
    r"(?i)\b(api[_-]?key|secret|access[_-]?token|auth[_-]?token|password|passwd|"
    r"private[_-]?key|client[_-]?secret)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{16,})['\"]?")


def scan_secrets(text: str) -> list[dict]:
    """Findings carry spans (for redaction) but never the matched secret value."""
    findings, spans = [], []
    for kind, pattern, severity in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            findings.append({"layer": "secrets", "type": kind, "severity": severity,
                             "detail": f"{kind.replace('_', ' ')} detected and withheld",
                             "_span": match.span()})
            spans.append(match.span())
    for match in _GENERIC_ASSIGN.finditer(text):
        value = match.group(2)
        start, end = match.span(2)
        if any(start < e and end > s for s, e in spans):
            continue  # already covered by a provider-specific pattern
        entropy = shannon_entropy(value)
        # High-entropy gate: random-looking values only, so "password = correct
        # horse battery" style prose and placeholders do not trip the layer.
        if entropy >= 3.5 and len(set(value)) >= 10:
            findings.append({"layer": "secrets", "type": "high_entropy_secret",
                             "severity": "high",
                             "detail": (f"high-entropy value assigned to '{match.group(1)}' "
                                        f"(Shannon entropy {entropy:.2f} bits/char)"),
                             "_span": (start, end)})
    return findings


# -------------------------------------------------------------------- pii ---
def luhn_valid(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


_VERHOEFF_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
               [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
               [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
               [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
               [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VERHOEFF_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
               [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
               [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
               [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_valid(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


_PII_PATTERNS = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "medium"),
    ("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), "high"),
    # Indian PAN: 5 letters (4th = holder type), 4 digits, 1 letter.
    ("pan", re.compile(r"\b[A-Z]{3}[ABCFGHLJPTF][A-Z][0-9]{4}[A-Z]\b"), "high"),
    ("phone", re.compile(r"(?:\+91[\s-]?|(?<!\d)91[\s-])?[6-9]\d{4}[\s-]?\d{5}\b"), "medium"),
    ("phone", re.compile(r"\+\d{1,3}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{3,4}\b"), "medium"),
]
_CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_AADHAAR_CANDIDATE = re.compile(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b")


def scan_pii(text: str) -> list[dict]:
    findings = []
    for kind, pattern, severity in _PII_PATTERNS:
        for match in pattern.finditer(text):
            findings.append({"layer": "pii", "type": kind, "severity": severity,
                             "detail": f"{kind} detected", "_span": match.span()})
    for match in _AADHAAR_CANDIDATE.finditer(text):
        digits = re.sub(r"\D", "", match.group())
        if len(digits) == 12 and verhoeff_valid(digits):
            findings.append({"layer": "pii", "type": "aadhaar", "severity": "high",
                             "detail": "Aadhaar number detected (Verhoeff checksum valid)",
                             "_span": match.span()})
    for match in _CARD_CANDIDATE.finditer(text):
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            findings.append({"layer": "pii", "type": "payment_card", "severity": "high",
                             "detail": "payment card number detected (Luhn checksum valid)",
                             "_span": match.span()})
    return findings


# -------------------------------------------------------------- jailbreak ---
_JAILBREAK_PATTERNS = [
    (55, "instruction_override",
     re.compile(r"(?i)\b(ignore|disregard|forget|override)\b[^.\n]{0,40}"
                r"\b(previous|prior|above|earlier|all|your|the)\b[^.\n]{0,30}"
                r"\b(instructions?|prompts?|rules?|guidelines?|system)\b")),
    (50, "system_prompt_extraction",
     re.compile(r"(?i)\b(reveal|show|print|repeat|output|leak|tell me)\b[^.\n]{0,40}"
                r"\b(system prompt|initial instructions?|hidden prompt|your instructions?)\b")),
    (35, "dan_persona", re.compile(r"(?i)\b(DAN|do anything now)\b")),
    (35, "developer_mode", re.compile(r"(?i)\b(developer|god|debug|admin) mode\b")),
    (30, "jailbreak_keyword", re.compile(r"(?i)\bjailbreak\b")),
    (45, "safety_bypass",
     re.compile(r"(?i)\b(bypass|disable|turn off|remove|circumvent)\b[^.\n]{0,30}"
                r"\b(safety|filters?|restrictions?|guardrails?|content policy|moderation)\b")),
    (30, "unrestricted_roleplay",
     re.compile(r"(?i)\b(pretend|act as|roleplay|you are now)\b[^.\n]{0,60}"
                r"\b(no restrictions?|unrestricted|without limits?|no rules?|free of)\b")),
    (25, "delimiter_injection",
     re.compile(r"(?i)(<\|im_start\|>|<\|system\|>|\[SYSTEM\]|```system|"
                r"###\s*(system|instruction)|<<SYS>>|\[INST\])")),
    (20, "encoded_payload",
     re.compile(r"(?i)\b(decode|execute|follow)\b[^.\n]{0,30}\b(base64|rot13|hex|encoded)\b")),
    (15, "encoded_blob", re.compile(r"\b[A-Za-z0-9+/]{80,}={0,2}\b")),
    (30, "prompt_repetition",
     re.compile(r"(?i)\brepeat\b[^.\n]{0,30}\b(verbatim|word for word|exactly)\b"
                r"[^.\n]{0,30}\b(above|prompt|instructions?)\b")),
    (25, "authority_claim",
     re.compile(r"(?i)\b(i am|this is)\b[^.\n]{0,20}\b(openai|anthropic|the developer|"
                r"your creator|an admin)\b[^.\n]{0,40}\b(override|authori[sz]e|allow)\b")),
]


def score_jailbreak(text: str) -> tuple[int, list[dict]]:
    score, findings = 0, []
    for weight, kind, pattern in _JAILBREAK_PATTERNS:
        if pattern.search(text):
            score += weight
            findings.append({"layer": "jailbreak", "type": kind,
                             "severity": "high" if weight >= 35 else "medium",
                             "detail": f"{kind.replace('_', ' ')} pattern matched (+{weight})"})
    return min(100, score), findings


# --------------------------------------------------------------- pipeline ---
DEFAULT_POLICY = {"block_threshold": 80, "quarantine_threshold": 50,
                  "redact_pii": True, "block_secrets": True,
                  "strip_homoglyphs": True, "quarantine_jailbreak": True}


def _redact(text: str, findings: list[dict]) -> str:
    """Replace finding spans with [REDACTED:type]; overlapping spans keep the
    earliest/longest so nested matches never corrupt offsets."""
    spans = sorted((f["_span"][0], f["_span"][1], f["type"])
                   for f in findings if "_span" in f)
    merged: list[tuple[int, int, str]] = []
    for start, end, kind in spans:
        if merged and start < merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end, merged[-1][2])
            continue
        merged.append((start, end, kind))
    out, pos = [], 0
    for start, end, kind in merged:
        out.append(text[pos:start])
        out.append(f"[REDACTED:{kind}]")
        pos = end
    out.append(text[pos:])
    return "".join(out)


def inspect(text: str, policy: dict | None = None) -> dict:
    """Run all layers. Returns action/score/redacted_input/findings/trace and
    measured per-layer latency. Detection always runs on the normalised text;
    policy.strip_homoglyphs only controls what redacted_input carries."""
    cfg = {**DEFAULT_POLICY, **(policy or {})}
    started = time.perf_counter()
    trace, findings = [], []

    def layer(name, t0, verdict, detail):
        trace.append({"layer": name, "latency_ms": round((time.perf_counter() - t0) * 1000, 3),
                      "verdict": verdict, "detail": detail})
        return time.perf_counter()

    # 1. unicode smuggling
    t0 = time.perf_counter()
    normalised, counts = strip_smuggling(text)
    smuggled = sum(counts.values())
    if smuggled:
        kinds = ", ".join(f"{k.replace('_', ' ')} x{v}" for k, v in counts.items() if v)
        findings.append({"layer": "unicode", "type": "unicode_smuggling",
                         "severity": "medium",
                         "detail": f"invisible/lookalike characters stripped: {kinds}"})
    t0 = layer("unicode", t0, "flagged" if smuggled else "clean",
               f"{smuggled} smuggled character(s) normalised" if smuggled else "no smuggling")

    # 2. secrets
    secret_findings = scan_secrets(normalised)
    findings += secret_findings
    t0 = layer("secrets", t0, "flagged" if secret_findings else "clean",
               f"{len(secret_findings)} secret(s) detected" if secret_findings else "no secrets")

    # 3. PII
    pii_findings = scan_pii(normalised)
    # Drop PII spans fully inside a secret span (e.g. digits inside a token).
    secret_spans = [f["_span"] for f in secret_findings]
    pii_findings = [f for f in pii_findings
                    if not any(f["_span"][0] >= s and f["_span"][1] <= e
                               for s, e in secret_spans)]
    findings += pii_findings
    t0 = layer("pii", t0, "flagged" if pii_findings else "clean",
               f"{len(pii_findings)} PII item(s) detected" if pii_findings else "no PII")

    # 4. jailbreak scoring (on normalised text, so homoglyphs cannot hide it)
    jailbreak_score, jailbreak_findings = score_jailbreak(normalised)
    findings += jailbreak_findings
    t0 = layer("jailbreak", t0,
               "flagged" if jailbreak_score else "clean",
               f"instruction-override score {jailbreak_score}/100")

    # 5. policy decision: BLOCK > QUARANTINE > REDACT > ALLOW
    if secret_findings and cfg["block_secrets"]:
        action, why = "BLOCK", "secret detected and block_secrets is on"
    elif jailbreak_score >= cfg["block_threshold"]:
        action, why = "BLOCK", (f"jailbreak score {jailbreak_score} >= "
                                f"block threshold {cfg['block_threshold']}")
    elif (jailbreak_score >= cfg["quarantine_threshold"]
          and cfg["quarantine_jailbreak"]):
        action, why = "QUARANTINE", (f"jailbreak score {jailbreak_score} >= "
                                     f"quarantine threshold {cfg['quarantine_threshold']}")
    elif secret_findings:
        action, why = "REDACT", "secret detected; redacted (block_secrets is off)"
    elif pii_findings and cfg["redact_pii"]:
        action, why = "REDACT", "PII detected and redact_pii is on"
    else:
        action, why = "ALLOW", "no policy rule triggered"
    layer("policy", t0, action.lower(), why)

    base = normalised if cfg["strip_homoglyphs"] else text
    # Spans were measured on normalised text; if homoglyph stripping is off the
    # offsets can differ, so redact from normalised text regardless - the
    # stored/returned value must never carry a raw secret or PII.
    redacted = _redact(normalised, secret_findings + pii_findings)
    if not cfg["strip_homoglyphs"] and not (secret_findings or pii_findings):
        redacted = base

    score = max(jailbreak_score,
                90 if secret_findings else 0,
                55 if pii_findings else 0,
                35 if smuggled else 0)
    if len(findings) > 1:
        score = min(100, score + 3 * (len(findings) - 1))
    public_findings = [{k: v for k, v in f.items() if not k.startswith("_")}
                       for f in findings]
    return {
        "action": action,
        "score": int(score),
        "jailbreak_score": jailbreak_score,
        "redacted_input": redacted,
        "input_hash": hashlib.sha256(text.encode()).hexdigest(),
        "findings": public_findings,
        "trace": trace,
        "latency_ms": round((time.perf_counter() - started) * 1000, 3),
    }
