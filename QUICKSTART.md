# agbridge quickstart

This walkthrough connects an AI assistant to a remote machine through
agbridge:

```
AI client -> agbridge CLI -> gateway <- agbridge daemon on the remote machine
```

The AI assistant runs one agbridge command per action. The CLI and daemon
both dial the gateway outbound over TLS WebSocket. Device enrollment
uses the name `bridge` for the CLI role.

## 0. Before You Start

You need:

- A gateway host reachable by both machines, usually on TCP 443.
- The `agbridge` binary installed on the gateway host, daemon host, and
  AI client host.
- A hostname for the gateway, for example `gw.example.com`.

Install:

```bash
curl -sSL https://github.com/pw0rld/agbridge/raw/main/scripts/install.sh | bash
agbridge --help
```

In the examples below:

- Gateway config lives under `/etc/agbridge`.
- The daemon is named `lab01`.
- The bridge is named `peter-laptop`.
- The daemon advertises `/home/me/projects` as the starting directory.

Commands that write under `/etc` or bind port 443 must run with the
appropriate service permissions. Use `sudo`, a reverse proxy, or a
non-privileged test port to match your environment.

## 1. Start the Gateway

On the gateway host:

```bash
sudo mkdir -p /etc/agbridge /var/log/agbridge

agbridge cert gen \
  --cn gw.example.com \
  --out /etc/agbridge
```

Create `/etc/agbridge/gateway.yaml`:

```yaml
listen: 0.0.0.0:443
public_url: wss://gw.example.com/
audit_path: /var/log/agbridge/audit.jsonl
agents: []
daemons: []
```

Start the gateway:

```bash
agbridge gateway \
  --config /etc/agbridge/gateway.yaml \
  --cert /etc/agbridge/cert.pem \
  --key /etc/agbridge/key.pem
```

Keep this process running with systemd, tmux, or your supervisor of
choice.

## 2. Enroll the Daemon

On the gateway host, issue a one-shot token for the daemon:

```bash
agbridge issue-token \
  --config /etc/agbridge/gateway.yaml \
  --role daemon \
  --name lab01 \
  --default-working-dir /home/me/projects \
  --ttl 30 \
  --json
```

The JSON output includes `token`, `gateway`, `expires_at`, and
`paste_command`. Run the paste command on the daemon host, or run the
equivalent command manually. The manual example leaves service startup
to the next command.

```bash
agbridge enroll \
  --gateway wss://gw.example.com/ \
  --token et_XXXXXXXXXXXXXXXXXX \
  --no-start-service \
  --state-dir ~/.config/agbridge
```

Add `--exec-enabled` when issuing the daemon token if the assistant should
be able to run remote commands. The daemon runs as a non-root system
account. That account's permissions determine which files it can access.
`--default-working-dir` sets the starting directory for relative paths.

Enrollment runs connectivity diagnostics, generates the daemon Noise key
locally, exchanges the token for an API key and policy, then writes:

```text
~/.config/agbridge/state.json
~/.config/agbridge/daemon_noise.key
```

If enrollment hasn't already started the daemon as a service, start it:

```bash
agbridge daemon --state-dir ~/.config/agbridge
```

Expected log:

```text
daemon: handshake ok, awaiting Route frames
```

## 3. Enroll the Bridge

On the gateway host, issue a bridge token targeting the daemon:

```bash
agbridge issue-token \
  --config /etc/agbridge/gateway.yaml \
  --role bridge \
  --name peter-laptop \
  --target lab01 \
  --ttl 30 \
  --json
```

On the AI client host, run the printed paste command, or enroll manually:

```bash
agbridge enroll \
  --gateway wss://gw.example.com/ \
  --token et_YYYYYYYYYYYYYYYYYY \
  --state-dir ~/.config/agbridge
```

Bridge enrollment writes:

```text
~/.config/agbridge/state.json
~/.config/agbridge/bridge_noise.key
```

## 4. Use the CLI

Run these commands on the AI client host.

```bash
agbridge status
agbridge caps
agbridge pwd
agbridge ls .
agbridge grep "TODO" .
```

Use `agbridge cd /home/me/projects/myrepo` to update the remote working
directory for subsequent calls. If you enabled execution during daemon
enrollment, you can run tests in that directory.

```bash
agbridge exec -- go test ./...
```

Share the output of `agbridge ai-help` with your assistant and ask it to use
agbridge from its shell. Each call starts a CLI subprocess. See the
[README](README.md#cli-reference) for file reads, writes, and transfers.

## Troubleshooting

### `agbridge daemon` says `either --state-dir or --config is required`

Pass the state directory explicitly:

```bash
agbridge daemon --state-dir ~/.config/agbridge
```

### Client says `agbridge: command not found`

Check that the binary is installed and its directory is on the PATH
used by your assistant. Restart the client if it was already running
when PATH changed.

### Daemon never reaches `handshake ok`

Check:

- The daemon can reach the gateway hostname and port.
- The gateway process is running.
- The token was issued against the same gateway state.
- The gateway audit log contains `auth_failed`, `daemon_offline`, or
  other route/auth events.

If you re-enrolled a device with the same name, revoke the stale record
and re-issue a token:

```bash
agbridge gateway-revoke --config /etc/agbridge/gateway.yaml --name lab01
```

Then send SIGHUP to the running gateway process.

### A file operation fails

Check the daemon account's permissions on the remote path. Use
`agbridge pwd` to see the base for relative paths and `agbridge caps` to
inspect the daemon's advertised configuration.

### `exceeds_max_size`

`cat` and `write` have a 10 MiB inline cap. For larger reads, use
`cat --offset N --limit N` or stream the file to disk with `get`. Use
`put` to upload larger files. Both `get` and `put` have a 1 GiB limit.

### State Locations

| Role | Files |
|---|---|
| daemon | `~/.config/agbridge/state.json`, `daemon_noise.key` |
| bridge | `~/.config/agbridge/state.json`, `bridge_noise.key` |
| gateway | `gateway.yaml`, `gateway-state.json`, `tokens.json`, audit JSONL |

## Going Further

- [README](README.md): architecture, security model, and CLI reference.
- [ROADMAP](ROADMAP.md): shipped work and known next items.
- `agbridge --help`: command and flag reference.
