# Lab guide

1. Run the clean sample and confirm score 100, verdict CLEAN:
   `python3 llm_agent_trace_security_auditor.py examples/sample-clean.jsonl`
2. Run the exposed sample with the example policy. Trace the chain:
   untrusted web content, planted instruction, unapproved outbound POST to a
   non-allowlisted domain carrying PII.
3. Run the critical sample as JSON and find the approval mismatch: the human
   approved `read_file`, the agent ran `shell`.
4. Export your own agent trace to JSONL, map the fields using
   docs/trace-format.md, and audit it.
5. Add a CI gate: `--fail-on high` exits 2, failing the build when a
   regression trace shows a high or critical finding.
6. Tune examples/policy.json: set `allowed_domains` to the domains your
   agent may legitimately contact and `token_budget` to your per-task cap.
