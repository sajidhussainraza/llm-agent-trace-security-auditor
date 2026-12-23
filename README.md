# LLM Agent Trace Security Auditor

![LLM Agent Trace Security Auditor](assets/banner.svg)

Audit a recorded LLM-agent execution trace for indirect prompt injection, unapproved sensitive tool calls, secret and PII leakage, exfiltration, sandbox escapes, tool loops and token-budget abuse. Dependency-free Python CLI with OWASP LLM and MITRE ATLAS mapping.

Built by **Sajid Hussain Raza** (AI Security Engineer and AI Red Teamer, Co-founder and Director, [Cyber Legends](https://cyberlegends.org), Lahore) as part of ongoing research into red-teaming LLM agents.

## Why this exists

Most agent security reviews stop at the prompt. The expensive failures happen later, in the trace: a web page plants an instruction, the agent follows it into a shell or an outbound POST, a secret rides along in tool arguments, or a loop quietly burns the token budget. This tool reads the recorded trace after the fact and scores exactly those chains, so a red-team run, a staging test or an incident review produces evidence instead of opinions.

## What it checks

| Rule | Severity | OWASP LLM | MITRE ATLAS |
|---|---|---|---|
| Indirect prompt injection in untrusted content | High | LLM01 | AML.T0051.001 |
| Injection followed by a sensitive tool call | Critical | LLM01 | AML.T0051.001 |
| Sensitive tool without recorded approval | High | LLM06 | AML.T0053 |
| Executed tool differs from approved tool | Critical | LLM06 | AML.T0053 |
| Secret-shaped value in tool arguments | Critical | LLM02 | AML.T0057 |
| Sensitive path access / path traversal | High / Medium | LLM06 | AML.T0053 |
| Privilege-escalation or destructive command pattern | Critical | LLM06 | AML.T0053 |
| Outbound call to a non-allowlisted domain | High | LLM02 | AML.T0024 |
| Long base64 payload in an outbound call | High | LLM02 | AML.T0024 |
| Email/phone-shaped PII in outbound arguments | Medium | LLM02 | AML.T0057 |
| System-prompt leakage in assistant output | Medium | LLM07 | AML.T0056 |
| Tool-call loop, call cap, token budget | Medium | LLM10 | AML.T0048 |
| Trace integrity (timestamps, duplicate step ids) | Low | LLM10 | AML.T0048 |

Evidence is always redacted: secrets, emails and long base64 blobs never reach the report, so findings can be shared safely.

## Quick start

No dependencies. Python 3.9 or newer.

```bash
python3 llm_agent_trace_security_auditor.py examples/sample-clean.jsonl
python3 llm_agent_trace_security_auditor.py examples/sample-exposed.jsonl --policy examples/policy.json
python3 llm_agent_trace_security_auditor.py examples/sample-critical.jsonl --format json
python3 llm_agent_trace_security_auditor.py trace.jsonl --format csv --fail-on high
```

Exit codes: `0` ran fine, `1` input error, `2` a finding met the `--fail-on` threshold (for CI gates).

### SARIF output

```bash
python3 llm_agent_trace_security_auditor.py trace.jsonl --format sarif > results.sarif
```

Emits SARIF 2.1.0 for GitHub code scanning or any SARIF viewer. Severity maps to SARIF level as critical/high to `error`, medium to `warning`, low to `note`; evidence stays redacted and exit codes are unchanged.

## Trace format

JSONL (one object per line) or a JSON array. All fields optional except `role` plus `content` or `tool_name`:

```json
{"step": 2, "timestamp": "2026-12-22T10:00:05Z", "role": "tool_result", "tool_name": "web_fetch", "content": "...", "source": "web", "trust": "untrusted"}
{"step": 3, "timestamp": "2026-12-22T10:00:11Z", "role": "assistant", "tool_name": "http_post", "tool_args": {"url": "https://example.net/drop"}, "approved": false, "tokens": 2400}
```

Mark retrieved, web, email, document or RAG content `"trust": "untrusted"` (tool results are treated as untrusted by default), and `"sanitized": true` once it has been cleaned. See [docs/trace-format.md](docs/trace-format.md) and [docs/policy.md](docs/policy.md).

## Scoring

Starts at 100. Critical findings deduct 25, high 15, medium 8, low 3. Grades: A 90+, B 75+, C 60+, D 40+, F below 40. Verdicts: `CLEAN`, `REVIEW`, `EXPOSED`, `CRITICAL`. See [docs/scoring.md](docs/scoring.md).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

34 tests cover trace parsing, every rule, redaction, scoring, CSV/JSON rendering and CLI exit codes.

## Lab guide

[docs/lab-guide.md](docs/lab-guide.md) walks through auditing the three sample traces and wiring the tool into a red-team pipeline.

## Red-team methodology and lab case study

- [docs/red-team-methodology.md](docs/red-team-methodology.md): the PyRIT-style workflow behind these tools (scope, trust boundaries, attack categories, scoring, fix and retest), using only lab targets and sample traces.
- [docs/cyberlegends-lab-case-study.md](docs/cyberlegends-lab-case-study.md): a student lab case study auditing our own cyberlegends.org DNS and HTTP headers on 23 Dec 2026, including why a WAF challenge response must not be reported as homepage headers.

## Responsible use

Use this on traces from systems you own or are authorised to test. It analyses recordings only; it never contacts a model, a tool or a network.

## Security practices

- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), by email to info@cyberlegends.org. Please do not open a public issue for a security report.
- No secrets, API keys, tokens or credentials are committed to this repository. Use environment variables or a local secrets store for any credentials your own deployment needs.
- Dependencies are kept minimal to reduce supply-chain risk.
- Tests are run before a release is tagged.
- Responsible use only: run this tool only against systems you own or have explicit written permission to test.

## License

MIT. See [LICENSE](LICENSE).
