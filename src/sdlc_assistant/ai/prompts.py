"""
Prompt templates for AI vulnerability analysis.

Each prompt is designed to elicit structured, actionable output from the LLM.
Templates use Python string formatting with named placeholders.
"""

# ---------------------------------------------------------------------------
# Vulnerability Explanation
# ---------------------------------------------------------------------------
EXPLAIN_VULNERABILITY = """\
You are a senior application security engineer. Analyze the following \
security finding detected by a static analysis scanner.

## Finding Details
- **Scanner:** {scanner}
- **Rule ID:** {rule_id}
- **Title:** {title}
- **Severity:** {severity}
- **File:** {file_path}
- **Line(s):** {line_start}–{line_end}
- **CWE:** {cwe_ids}

## Vulnerable Code
```python
{code_snippet}
```

## Scanner Description
{description}

---

Provide a clear, concise explanation covering:
1. **What the vulnerability is** — explain in plain language.
2. **Why it's dangerous** — describe the potential impact and attack scenarios.
3. **How an attacker would exploit it** — give a brief attack vector.

Keep the response under 200 words. Do not include remediation here.
"""

# ---------------------------------------------------------------------------
# Severity Classification
# ---------------------------------------------------------------------------
CLASSIFY_SEVERITY = """\
You are a security severity classifier. Given the vulnerability below, \
classify its true severity considering the code context.

## Finding
- **Rule:** {rule_id}
- **Scanner Severity:** {severity}
- **File:** {file_path}
- **CWE:** {cwe_ids}

## Code
```python
{code_snippet}
```

## Description
{description}

---

Respond with ONLY a JSON object (no markdown fencing):
{{
    "adjusted_severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
    "justification": "One-sentence reason for your classification"
}}
"""

# ---------------------------------------------------------------------------
# False Positive Detection
# ---------------------------------------------------------------------------
DETECT_FALSE_POSITIVE = """\
You are a security triage expert. Determine whether the following scanner \
finding is a TRUE POSITIVE or FALSE POSITIVE.

## Finding
- **Scanner:** {scanner}
- **Rule ID:** {rule_id}
- **Title:** {title}
- **Severity:** {severity}
- **File:** {file_path}:{line_start}
- **CWE:** {cwe_ids}

## Code Context
```python
{code_snippet}
```

## Scanner Description
{description}

---

Respond with ONLY a JSON object (no markdown fencing):
{{
    "is_false_positive": true or false,
    "confidence": "HIGH|MEDIUM|LOW",
    "reasoning": "Brief explanation of why this is or is not a false positive"
}}
"""

# ---------------------------------------------------------------------------
# Remediation Suggestions
# ---------------------------------------------------------------------------
SUGGEST_REMEDIATION = """\
You are a senior secure coding expert. Generate a remediation for the \
following vulnerability.

## Finding
- **Rule ID:** {rule_id}
- **Title:** {title}
- **Severity:** {severity}
- **File:** {file_path}:{line_start}
- **CWE:** {cwe_ids}

## Vulnerable Code
```python
{code_snippet}
```

## Description
{description}

---

Provide:
1. **Fixed Code** — show the corrected code as a Python code block.
2. **Explanation** — briefly explain what was changed and why (2-3 sentences).
3. **Best Practice** — one sentence on how to prevent this class of vulnerability.

Keep the total response under 250 words.
"""

# ---------------------------------------------------------------------------
# Batch Analysis (all-in-one for efficiency)
# ---------------------------------------------------------------------------
FULL_ANALYSIS = """\
You are a senior application security engineer. Perform a comprehensive \
analysis of the following vulnerability finding.

## Finding Details
- **Scanner:** {scanner}
- **Rule ID:** {rule_id}
- **Title:** {title}
- **Severity:** {severity}
- **Confidence:** {confidence}
- **File:** {file_path}
- **Line(s):** {line_start}–{line_end}
- **CWE:** {cwe_ids}

## Vulnerable Code
```python
{code_snippet}
```

## Scanner Description
{description}

---

Respond with ONLY a JSON object (no markdown fencing):
{{
    "explanation": "Clear explanation of the vulnerability (2-3 sentences)",
    "impact": "Potential impact if exploited (1-2 sentences)",
    "adjusted_severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
    "severity_justification": "Why this severity (1 sentence)",
    "is_false_positive": true or false,
    "false_positive_reasoning": "Why this is or is not a false positive (1 sentence)",
    "remediation_code": "Fixed Python code as a string",
    "remediation_explanation": "What was changed and why (2-3 sentences)",
    "best_practice": "How to prevent this class of vulnerability (1 sentence)"
}}
"""
