# agbridge for AI agents

You're an AI assistant with shell access. Use these commands to operate the user's remote machine.

## Common commands

- `agbridge status` — verify connection and daemon `busy` state (call this first; non-blocking)
- `agbridge ls <path>` — list directory
- `agbridge pwd` — show the current remote working directory
- `agbridge cd <path>` — set the base for relative remote paths
- `agbridge cat <path>` — read file (10 MiB inline cap; `--json` uses `content_b64` if binary)
- `agbridge exec -- <command> [args]` — run a command (**NOTE:** exits `0` locally whenever remote transport/execution completes and does NOT propagate a non-zero remote exit code; pass `--json` and inspect `"exitcode"` to check remote exit status)
- `agbridge edit <path> --old "<old>" --new "<new>"` — replace one occurrence (backups stored in `.agbridge-backups/`)
- `agbridge write <path> --content "<text>"` — write file (parent directory must already exist)
- `agbridge grep [-F|--literal] <pattern> [path]` — search (`--json` returns `results: []` when empty)
- `agbridge get <remote> <local>` — verify and save a remote file (up to 1 GiB)
- `agbridge put <local> <remote>` — upload a local file (auto-creates missing remote parent dirs)

Multi-target: `agbridge -t <name> <command>` overrides the default daemon.
The daemon system account's permissions control remote file access.

## Token-saving priorities

- Prefer `edit` over `cat`+`write` for small changes
- Use `--content` for short inline text
- `grep` with `--max-results 10` if you only need a few hits, and `-F`/`--literal` for fixed strings
- `cat` with `--offset/--limit` to avoid loading large files

## Output

- Default stdout is human-readable
- Add `--json` to any command for stable structured output (top-level `_schema:1`)
- **`agbridge exec` exit status**: exits `0` locally whenever remote execution finishes, even if the remote command returned non-zero. Callers that care whether the remote process exited `0` MUST pass `--json` and check `"exitcode"`.
- On transport/tool error: exit 1, stderr has single-line JSON `{"code":"...","message":"...","retry_safe":true|false}`
- `code` is stable; branch on `code`, not `message`

## Common error codes

- `not_found` — path (or `write` parent directory) missing on daemon
- `exec_timeout` — process exceeded timeout
- `daemon_busy` — target daemon is handling another invocation. Wait for it to finish or back off before retrying.
- `network_lost` — connection interrupted (check `retry_safe` before repeating)
- `unknown_target` — `-t <name>` referred to a daemon not in state
- `ambiguous_match` — `edit` old_string occurred multiple times (use `--replace-all`)
- `exceeds_max_size` — file/output too large (use `cat --offset/--limit` or `get`)
