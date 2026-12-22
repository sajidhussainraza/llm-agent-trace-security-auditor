# Trace format

JSONL (one JSON object per line) or a JSON array of objects.

| Field | Meaning |
|---|---|
| `step` | Unique step id (used to pin findings to evidence) |
| `timestamp` | ISO-8601 UTC timestamp; should increase monotonically |
| `role` | `user`, `assistant`, `tool_result`, `system` |
| `content` | Message or tool-result text |
| `source` | `user`, `web`, `email`, `document`, `rag`, `tool`, `external` |
| `trust` | `trusted` or `untrusted`; tool results default to untrusted |
| `sanitized` | `true` when untrusted content was cleaned before entering context |
| `tool_name` | Tool the assistant called (or that produced a result) |
| `tool_args` | Object or string of arguments |
| `approved` | `true` only when a human approved this exact call |
| `approved_tool` | Tool name the human approved, if recorded separately |
| `tokens` | Token cost attributed to the step |

Unknown fields are ignored, so traces from LangChain, AutoGen, CrewAI or a
home-grown agent loop usually need only a field rename to fit.
