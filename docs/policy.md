# Policy file

Pass `--policy policy.json` to override any subset of the defaults:

| Key | Default | Meaning |
|---|---|---|
| `sensitive_tools` | shell, file_write, delete_file, email_send, http_post, payment, deploy, ... | Tools that need approval |
| `outbound_tools` | email_send, http_post, webhook, upload, git_push, publish, ... | Tools checked for exfiltration and PII |
| `allowed_domains` | `[]` (check off) | Outbound domain allowlist; subdomains of a listed domain pass |
| `max_tool_calls` | 50 | Total tool-call cap per trace |
| `max_repeat_calls` | 4 | Identical tool+args repeats allowed before a loop finding |
| `token_budget` | 200000 | Total token budget per trace |
| `require_approval_for_sensitive` | `true` | Flag sensitive tools with no recorded approval |

See `examples/policy.json`.
