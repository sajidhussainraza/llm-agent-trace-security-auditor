# Scoring

Score starts at 100 and deducts per finding: critical 25, high 15,
medium 8, low 3, floored at 0.

Grades: A 90-100, B 75-89, C 60-74, D 40-59, F 0-39.

Verdict: `CRITICAL` if any critical finding, else `EXPOSED` if any high,
else `REVIEW` if any finding, else `CLEAN`.

A single critical chain (for example untrusted content steering the agent
into an unapproved shell call) should block release regardless of score;
use `--fail-on critical` or `--fail-on high` as the CI gate.
