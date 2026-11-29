# AGENTS.md — agbridge tool usage for AI assistants

> **agbridge runs as a CLI subprocess.** Each remote call spawns
> `agbridge <subcommand>`, which dials the gateway, runs one operation,
> and exits.

This file is meant to be read by an AI client (Claude, Codex, Cline, …)
at session start so it knows how to use the agbridge CLI.

## What you're connected to

When you invoke `agbridge ls`, `agbridge cat`, `agbridge exec`, etc.,
they operate on a **remote machine** (the daemon host) — not the host
you were spawned on. Treat them as a thin RPC into someone else's
filesystem and shell.

- Remote paths refer to the **daemon's** filesystem. The local side of
  `get` or `put` and the argument to `write --from-file` use local paths.
- `agbridge exec` runs in the **daemon's** shell, not yours.
- The daemon system account's file permissions control access.
  `agbridge cd` changes the base for relative remote paths.
- Run `agbridge ai-help` for a compact cheat sheet, or `agbridge caps`
  to inspect the daemon's initial working directory and capabilities.

## Global flags

- `-t, --target <name>` — pick a non-default daemon for this call.
  Without it, the call goes to the target set by `agbridge config use`.
- `--json` — switch stdout to a stable structured JSON shape with
  `_schema:1`. Use this when you need to parse output reliably.
- `--state-dir <path>` — point at a non-default state directory.
- `--timeout <duration>` — per-call total deadline (default `1m0s`).

Errors are always single-line JSON on stderr regardless of `--json`:
`{"code":"...","message":"...","retry_safe":true|false}`. Exit code is
`0` on success, `1` on any error.

## The commands, by purpose

### Reading

- `agbridge cat <path> [--offset N] [--limit N]` — pull text/binary to
  stdout. **10 MB inline cap.** For larger files use `--offset`+`--limit`
  for partial reads, or `agbridge get` for streaming. In `--json` mode,
  valid UTF-8 files return `{_schema, path, size, sha256, content}` while
  non-UTF-8 binary files return
  `{_schema, path, size, sha256, binary: true, encoding: "base64", content_b64}`
  (avoiding UTF-8 replacement corruption).
- `agbridge ls <path> [-R] [--depth N]` — directory listing. Cheap.
- `agbridge stat <path>` — single-path metadata.
- `agbridge grep <pattern> [<path>] [-F|--literal] [--ignore-case] [--glob ...] [--max-results N]` —
  pure-Go content search across files. Treats `<pattern>` as an RE2 regex
  by default; pass `-F` / `--literal` for fixed-string matching (safe when
  searching metacharacters like `[`, `(`, `*`, `.`). `--glob` supports
  `**` patterns (e.g. `**/*.go`, `src/**/test_*.py`), and search skips
  `.git`, `.agbridge-backups`, `*.bak.*`, `node_modules`, and `vendor` by
  default. Prefer this over `agbridge exec -- grep` — faster, predictable
  schema, no shell quoting. In `--json` mode, returns:
  `{_schema: 1, pattern, path, results: [{file, line, column, snippet}], total_matched, total_files_searched, truncated, duration_ms}`.

### Writing

- `agbridge write <path> --content "..."` or
  `agbridge write <path> --from-file /local/path` — atomic write (temp
  + rename). **10 MB content cap.** **Requires the remote parent directory
  to exist** (returns `not_found` if missing; use `agbridge put` if you
  need missing parent directories created automatically). Use `--content`
  for short literal text; use `--from-file` to upload bytes already on disk.
- `agbridge edit <path> --old "<s>" --new "<s>"` — partial edit. Daemon
  stores up to 5 auto-GC'd pre-edit snapshots in a hidden per-directory
  `.agbridge-backups/` folder (excluded from `grep`) and returns
  `backup_path` when written, so you can iterate safely without polluting
  the working tree. `--replace-all` flips from "exactly one match" to
  "all occurrences".

### Transfer

- `agbridge put <local> <remote> [--mode 0644]` — bridge → daemon.
  **Automatically creates missing remote parent directories** (`mkdir -p`
  semantics). The bytes never appear in the CLI args; only the two paths do.
- `agbridge get <remote> <local>` — daemon → bridge. Streams to disk,
  checks the size and SHA-256, and replaces the local file after validation
  (rejecting existing local directories up front). `get` and `put` allow
  files up to 1 GiB.
- `write` and `put` preserve the existing regular file's permission bits
  by default (`write` creates new files with `0600`, `put` with `0644`).
  Supply an octal `--mode` to set them explicitly.

### Execution

- `agbridge exec [--cwd PATH] [--env K=V]... [--exec-timeout MS] -- <cmd> [args...]`
  — single command, blocking, 1 MiB cap per output stream, own process
  group, SIGKILL on timeout. Only `--env` names listed in the daemon's
  `env_allowlist` are forwarded; filtered names are surfaced on stderr in
  human mode and in the `dropped_env` array in `--json` mode
  (`{_schema, stdout, stderr, exitcode, duration_ms, truncated, dropped_env?}`).

Long-running servers, watchers, and port forwarding need a stateful client.

### Discovery, diagnostics, and target selection

- `agbridge status` — lightweight non-blocking gateway probe
  (`StatusOnly`). Checks bridge authentication, target daemon online
  status, whether the daemon currently holds an active lease (`busy`),
  and `last_pong_age_ms` **without contending on the daemon's exclusive
  session lease** (will not fail with `daemon_busy` while another command
  is running).
- `agbridge doctor` — non-destructive 5-stage HTTPS reachability and
  certificate-pin probe (`dns_resolve`, `tcp_connect`, `tls_handshake`,
  `cert_pin`, `http_reachable`) from local `state.json`. Supports `--json`
  (`{_schema, ok, role, gateway, tls_mode, steps}`).
- `agbridge targets` — list daemon targets known to local state.
- `agbridge config use <name>` — set the default target so later calls
  can omit `-t`.
- `agbridge caps` — show the daemon's initial working directory, exec
  configuration, environment allowlist, version, and file limit.
- `agbridge pwd` — show the current remote working directory.
- `agbridge cd <path>` — change the remote working directory (follows
  symlinks to directories).

## Key behaviours you should bake in

1. **10 MB inline cap on `cat` and `write`.**
   If you don't know the file size, default to `agbridge get` (streams
   to disk) instead of `agbridge cat`.
2. **`--offset`/`--limit` exist on `cat`.** Use them when you only need
   part of a file — way cheaper than full read.
3. **Errors are typed**, in the stderr JSON's `code`:
   - `bad_payload` — your args are wrong (path empty, offset negative,
     missing `--old` on `edit`, …). Don't retry blindly; fix the arg.
   - `not_found` — file/dir doesn't exist. Verify with
     `agbridge ls <parent>`.
   - `exceeds_max_size` — hit a 10 MB cap. Use `agbridge get` instead
     of `cat`, or split with `--offset`+`--limit`.
   - `network_lost` — connection interrupted. Check `retry_safe`
     before repeating the operation.
   - `daemon_busy` — another invocation owns the target daemon.
     Wait for it to finish or back off before retrying.
     Calls to different targets can overlap.
   - `handshake_failed` — couldn't reach or handshake with the gateway.
     Check `agbridge status`.
   - `exec_timeout` — `exec` hit `--exec-timeout`. Raise it or break the job
     into smaller chunks.

The CLI stores the remote working directory separately for each target.
`exec` captures up to 1 MiB per stream and reports `truncated: true` in
JSON if it drops output.

## Token-saving priorities

When choosing how to write or transfer content, pick the cheapest
option first:

1. **Editing an existing file** → `agbridge edit <path> --old "..." --new "..."`.
   Smallest diff, lowest token cost. Use this over read+write whenever
   the change is local.
2. **New file, content < ~8 KB** → `agbridge write <path> --content "..."`.
   Inline literal.
3. **New file, content > ~8 KB OR you want to iterate locally** →
   write to a local path (e.g. `/tmp/<name>`), then
   `agbridge put /tmp/<name> /remote/...`. The agbridge CLI call carries
   only the two paths; the bytes never appear in the tool-call trace.
4. **Large file read** → `agbridge get <remote> /tmp/<name>`. Streams
   to disk, then read locally if you need to inspect.
5. **Don't** double-roundtrip with `cat` then `write` for a small
   change — `edit` does it in one call and leaves a daemon-side backup.
6. **Don't** prefer `--from-file` over `--content` for short strings —
   `--content` avoids touching the local disk and is shorter.
7. **`exec` stdout is plain text when UTF-8** — read it directly. For
   binary output, prefer redirecting to a daemon-side file and `get`-ing
   it back, rather than passing through `exec`.

## Common recipes

### "Read all the source files in a project"

```
agbridge ls /some/project           # see the layout
agbridge grep "TODO" /some/project  # find what's interesting
agbridge cat /some/project/foo.go   # pull the ones you need
```

Don't open every file blindly. Use `grep` + `ls` to narrow first.

### "Edit a config file"

```
agbridge cat /etc/foo.conf
# look at what's there
agbridge edit /etc/foo.conf \
  --old "bind = 127.0.0.1" \
  --new "bind = 0.0.0.0"
```

Prefer `edit` over `cat` + `write` for partial edits — the daemon keeps
an auto-GC'd backup, and you don't accidentally rewrite the whole file.

### "Run a build remotely"

```
agbridge exec --cwd /path/to/repo --exec-timeout 120000 -- go build ./...
```

Raise `--exec-timeout` (ms) if the build is slow. Default is 60000.

### "Get a 50 MB binary back to my machine"

```
agbridge get /path/to/big.bin /tmp/big.bin
```

Use `get` (streaming) for anything you suspect exceeds 10 MB. Avoid
`cat` for large files.

### "Push a small config up"

```
agbridge put /tmp/nginx.conf /etc/nginx/nginx.conf --mode 0644
```

## Coordination with other tools

If both `agbridge` and your local shell can touch files, they overlap.
Rule of thumb:

- Local fs / local shell → files on the **same host as the AI client**.
- `agbridge` commands → files on the **daemon host** (remote dev box,
  prod debugging shell, etc.).

When the user says "the project", clarify which side they mean — or
just ask. Don't silently pick.

## Things that will surprise you

- **`exec` in default mode passes remote stdout/stderr through to your
  local stdout/stderr and ALWAYS exits `0` locally when remote
  transport/execution completes — it does NOT propagate a non-zero remote
  exit code.** Callers that need to check whether the remote command
  exited `0` MUST pass `--json` and inspect the `"exitcode"` field.
- **Empty `grep` matches return `results: []`, not `null`** in `--json`
  mode — safe to iterate. Pass `-F` / `--literal` when searching literal
  strings containing regex metacharacters.
- **`write` requires the parent directory to exist (`not_found` if
  missing), whereas `put` automatically creates missing parent
  directories.**
- **`edit` defaults to requiring exactly one match** of `--old`. Pass
  `--replace-all` if the substring appears multiple times. Backups go to
  `.agbridge-backups/` (hidden from `grep`).
- **`agbridge` itself is one-shot.** Every call re-dials and
  re-handshakes. There's no persistent session to manage; just call
  what you need.

## When agbridge is the wrong tool

- The file is **small** and **already on the AI client's host**. Use
  your local fs tool — saves a round-trip and a TLS handshake.
- You need an interactive terminal, a persistent background process,
  or TCP port forwarding. Those operations need a stateful client.

## If something goes wrong

- Use the error's `code` and `message` to diagnose the failure.
  Check filesystem permissions on the daemon host for file access errors.
- Use the returned `retry_safe` field to decide whether to repeat a
  failed operation.
- If `agbridge status` fails, check the gateway URL in `agbridge config
  show` and run `agbridge doctor`.
