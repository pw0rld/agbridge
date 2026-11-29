# Upcoming release

**Rolling upgrade order:** upgrade the daemon fleet, then the gateway, then the CLI clients. An updated gateway recycles a legacy daemon connection after each CLI session to isolate replies. Calls can return `daemon_offline` while that daemon reconnects. Upgrade the daemon before relying on permission preservation for writes and uploads.

- `get` validates file size and SHA-256 before replacing the destination. New downloads use mode `0600` on Unix. Existing regular files keep their permission bits.
- `write` and `put` preserve existing regular file permission bits by default. New files use the previous default. Explicit `--mode` takes precedence.
- Calls to an occupied daemon return `daemon_busy`. An invocation to a different daemon can proceed independently.
- The CLI persists a remote working directory for each target. Command failures produce one JSON error record, and `exec --json` reports whether output was truncated.
