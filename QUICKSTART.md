# agbridge quickstart

This walkthrough connects an AI assistant to a remote machine through
agbridge:

```
AI client -> agbridge CLI -> gateway <- agbridge daemon on the remote machine
```

The AI assistant runs one `agbridge` command per action. Both the CLI
client and the daemon dial the gateway outbound over TLS 1.3 WebSocket.
Device enrollment uses the role name `bridge` for the AI client host.

## 0. Hosted vs Self-Hosted & Prerequisites

agbridge supports two gateway deployment topologies:

- **Hosted Agbridge Cloud (`wss://relay.agbridge.cloud/`)**: No gateway
  setup required. Create your **daemon** and **bridge** tokens in Cloud,
  skip Step 1, and pass `--tls-mode webpki` whenever running `agbridge enroll`
  manually.
- **Self-hosted gateway (`wss://gw.example.com/`)**: You run
  `agbridge gateway` on a Linux host reachable by both machines (usually
  TCP 443). Direct connections (or L4 TCP passthrough proxies) use
  certificate pinning (`--tls-mode pin`, the default); TLS-terminating
  reverse proxies use `--tls-mode webpki` (see below).

Install `agbridge` on Linux or macOS (installs to `$HOME/bin/agbridge` by
default and verifies `SHA256SUMS`):

```bash
curl -sSL https://github.com/pw0rld/agbridge/raw/main/scripts/install.sh | bash
export PATH="$HOME/bin:$PATH"
"$HOME/bin/agbridge" --help
```

> **Fresh host `$PATH` tip:** On brand-new Linux accounts where `~/bin` did
> not exist at login, the current shell may not have `$HOME/bin` on `PATH`
> yet. Add `export PATH="$HOME/bin:$PATH"` to your shell profile (or invoke
> `"$HOME/bin/agbridge"` directly — `issue-token` paste commands do this
> automatically).

> **Enrollment ordering (`daemon` before `bridge`):** Always enroll the
> **daemon** on the remote machine **before** enrolling any **bridge** that
> targets it. `POST /v1/enroll` checks that every target daemon is already
> registered so it can pin the daemon's Noise public key in the bridge's
> `state.json` (returning HTTP `409 Conflict` without consuming your bridge
> token if the daemon has not enrolled yet).

In the self-hosted examples below:

- Gateway config lives under `/etc/agbridge` (audit logs in `/var/log/agbridge`).
- The daemon is named `lab01` and starts in `/home/me/projects`.
- The AI client (`bridge`) is named `peter-laptop`.

---

## 1. Start a Self-Hosted Gateway

### Option A: Automated Provisioning (Recommended)

On your Linux gateway host, run `scripts/gateway-setup.sh` with `sudo`:

```bash
curl -sSL https://github.com/pw0rld/agbridge/raw/main/scripts/gateway-setup.sh \
  | sudo bash -s -- --domain gw.example.com
```

(Or from a local checkout: `sudo bash scripts/gateway-setup.sh --domain gw.example.com`, adding `--port 8443` if using a non-443 port.)

The script is idempotent and automatically:

1. Installs `/usr/local/bin/agbridge` (copying an existing binary on `PATH` or running `install.sh` with `INSTALL_DIR=/usr/local/bin`).
2. Creates a dedicated `agbridge` system user/group (`useradd --system`).
3. Generates a self-signed TLS certificate (`cert.pem`, `key.pem`, `pin.txt`) and `/etc/agbridge/gateway.yaml` with least-privilege permissions (`0750` dirs, `0600` `key.pem` and `gateway.yaml`, owned by `agbridge:agbridge`).
4. Installs and starts `/etc/systemd/system/agbridge.service` (with `CAP_NET_BIND_SERVICE` when port `< 1024`).

### Option B: Manual Setup

If you prefer not to use `gateway-setup.sh` (for example on non-systemd hosts or custom layouts), use `sudo` when writing under `/etc` and `/var`:

```bash
sudo groupadd --system agbridge
sudo useradd --system --gid agbridge --home-dir /var/lib/agbridge --no-create-home --shell /usr/sbin/nologin agbridge
sudo mkdir -p /etc/agbridge /var/lib/agbridge /var/log/agbridge
sudo chmod 0750 /etc/agbridge /var/lib/agbridge /var/log/agbridge

sudo "$HOME/bin/agbridge" cert gen \
  --cn gw.example.com \
  --out /etc/agbridge
```

Create `/etc/agbridge/gateway.yaml`:

```yaml
listen: 0.0.0.0:443
public_url: wss://gw.example.com/
audit_path: /var/log/agbridge/audit.jsonl
audit_max_bytes: 67108864
audit_max_backups: 5
agents: []
daemons: []
```

Lock down ownership and start the gateway:

```bash
sudo chmod 0600 /etc/agbridge/key.pem /etc/agbridge/gateway.yaml
sudo chown -R agbridge:agbridge /etc/agbridge /var/lib/agbridge /var/log/agbridge

sudo -u agbridge "$HOME/bin/agbridge" gateway \
  --config /etc/agbridge/gateway.yaml \
  --cert /etc/agbridge/cert.pem \
  --key /etc/agbridge/key.pem
```

### Reverse Proxies & `--tls-mode webpki`

- **Direct TLS or L4 TCP passthrough** (clients see the gateway's own `cert.pem`): keep the default `--tls-mode pin`. Enrollment pins the SHA-256 leaf fingerprint from `cert.pem` and verifies it before sending your token.
- **TLS-terminating reverse proxy / CDN** (Cloudflare, Caddy, Nginx, Traefik, AWS ALB terminating HTTPS with a public CA cert and forwarding to `agbridge gateway` on an upstream port): you **must** pass `--tls-mode webpki` to both `agbridge issue-token` (so the generated `paste_command` includes `--tls-mode webpki`) and manual `agbridge enroll` commands. Otherwise `pin` mode compares the proxy's public certificate against the origin gateway's `cert.pem` pin and fails at `token_exchange`.

---

## 2. Enroll the Daemon (First)

On the gateway host, issue a one-shot daemon token (`sudo` is required when `/etc/agbridge` is owned by `agbridge` or `root`):

```bash
sudo /usr/local/bin/agbridge issue-token \
  --config /etc/agbridge/gateway.yaml \
  --role daemon \
  --name lab01 \
  --default-working-dir /home/me/projects \
  --exec-enabled \
  --ttl 30
```

- Add `--tls-mode webpki` if your gateway sits behind a TLS-terminating reverse proxy.
- Add `--env-allowlist PATH,HOME,LANG,GOPATH` to customize allowed environment variables for `exec`, or `--forbidden-ports 22,5432` to block local ports.

Run the printed `paste_command` on the remote **daemon host**, or run `enroll` directly.

### Automatic systemd Service & Daemon State Paths

On Linux, daemon `enroll` installs and starts `agbridge-daemon.service` automatically unless `--no-start-service` is passed:

1. **Enrolling as a regular non-root user** (`agbridge enroll --gateway ... --token ...`):
   - Writes `~/.config/agbridge/state.json` and `~/.config/agbridge/daemon_noise.key`.
   - Installs a user unit at `~/.config/systemd/user/agbridge-daemon.service` (`systemctl --user status agbridge-daemon.service`; run `sudo loginctl enable-linger $USER` to keep it running across logouts).
2. **Enrolling with `sudo` as `root`** (`sudo "$HOME/bin/agbridge" enroll --gateway ... --token ... [--service-user <user>]`):
   - Because `agbridge daemon` refuses to run as `root`, `enroll` resolves a non-root account (`--service-user <user>`, or auto-detected distro user such as `ubuntu`, `debian`, `ec2-user`, or UID `1000`).
   - Writes daemon state to **`/home/<service-user>/.config/agbridge/state.json`** (and `daemon_noise.key`), **not** `/root/.config/agbridge/state.json`, and assigns ownership to `<service-user>`.
   - Installs and starts the system unit `/etc/systemd/system/agbridge-daemon.service` running as `User=<service-user>`.
3. **Manual foreground / non-systemd startup (`--no-start-service`)**:

   ```bash
   "$HOME/bin/agbridge" enroll \
     --gateway wss://gw.example.com/ \
     --token et_XXXXXXXXXXXXXXXXXX \
     --no-start-service

   "$HOME/bin/agbridge" daemon --state-dir ~/.config/agbridge
   ```

   Expected log when connected:

   ```text
   daemon: handshake ok, awaiting Route frames
   ```

---

## 3. Enroll the Bridge (Second)

Once `lab01` is enrolled, mint a bridge token on the gateway host (repeat `--target` to authorize multiple daemons on one bridge):

```bash
sudo /usr/local/bin/agbridge issue-token \
  --config /etc/agbridge/gateway.yaml \
  --role bridge \
  --name peter-laptop \
  --target lab01 \
  --ttl 30
```

(Pass `--tls-mode webpki` if behind a TLS-terminating reverse proxy.)

On the **AI client host**, run the printed `paste_command`, or enroll manually:

```bash
agbridge enroll \
  --gateway wss://gw.example.com/ \
  --token et_YYYYYYYYYYYYYYYYYY
```

Bridge enrollment writes `~/.config/agbridge/state.json` and
`~/.config/agbridge/bridge_noise.key` (`%USERPROFILE%\.config\agbridge` on Windows).

---

## 4. Verify, Harden & Manage Targets

### Verify Connectivity and State

On the AI client host (or daemon host, passing `--state-dir /home/<service-user>/.config/agbridge` if enrolled as a root system service):

```bash
# 5-stage HTTPS reachability + cert pin check (/healthz), no token needed:
agbridge doctor
agbridge doctor --json

# Inspect local state with api_key redacted (works for both bridge and daemon state):
agbridge config show

# Non-blocking gateway + target daemon status probe (reports online, busy, last_pong_age_ms):
agbridge status
agbridge status --json
```

### Multi-Target Selection

If your bridge was enrolled with multiple `--target` daemons:

```bash
agbridge targets            # list enrolled daemons and current default (*)
agbridge config use lab02   # switch the default target
agbridge -t lab01 status    # override target for a single command
```

### Enforce Strict Bridge Public-Key Pinning on the Daemon (Recommended)

New daemons default to `e2e_mode: optional` when first enrolled so they can register before any bridge Noise key exists. Once your bridge is enrolled, you can lock the daemon to accept **only** your bridge's X25519 public key (`e2e_mode: required`):

1. Read the bridge's public key on the AI client host (or derive/inspect `bridge_noise.key`; you can also pre-generate a key with `agbridge keygen --type noise --out ~/.config/agbridge/bridge_noise.key`). To print the enrolled bridge's public key on a self-hosted gateway or inspect local config, or when minting future daemon tokens pass `--strict --allowed-bridge-pubkey <pubkey>`.
2. On the **daemon host**, pin the bridge's base64 X25519 public key and upgrade `e2e_mode` to `required`:

```bash
agbridge config allow-bridge <BRIDGE_PUBKEY_B64> --strict
# Or if enrolled as a system service under <service-user>:
sudo -u <service-user> agbridge --state-dir /home/<service-user>/.config/agbridge \
  config allow-bridge <BRIDGE_PUBKEY_B64> --strict

# Restart the daemon so it reloads its immutable boot-time ACL:
sudo systemctl restart agbridge-daemon.service
```

---

## 5. Use the CLI

Run commands from the AI client host:

```bash
agbridge status
agbridge caps
agbridge pwd
agbridge ls .
agbridge grep -F "TODO" .
```

Use `agbridge cd /home/me/projects/myrepo` to change the remote working
directory for relative paths. If `--exec-enabled` was set on the daemon
token, run commands remotely:

```bash
agbridge exec -- go test ./...
agbridge exec --json -- go test ./...
```

> **Important — `agbridge exec` Remote Exit Codes:** `agbridge exec` exits
> `0` locally whenever remote transport and execution complete — it **does
> NOT** propagate a non-zero remote process exit code into the local exit
> status. Any script, CI step, or AI agent that needs to verify whether the
> remote command exited `0` **must** pass `--json` and inspect the
> `"exitcode"` field.

Share `agbridge ai-help` (or [AGENTS.md](AGENTS.md)) with your AI assistant
so it can call `agbridge` directly from its shell. See the
[README](README.md#cli-reference) for `cat`, `write` (requires existing
parent directory), `edit`, `put` (auto-creates parent directories), and `get`.

---

## Troubleshooting

### Client says `agbridge: command not found`

`install.sh` installs to `$HOME/bin/agbridge` by default. Ensure
`export PATH="$HOME/bin:$PATH"` is in your shell profile and restart any
running AI client so it inherits the updated `PATH`.

### TLS / `cert_pin` or `token_exchange` fails behind Cloudflare, Nginx, or Caddy

Your reverse proxy is terminating TLS with its own certificate instead of
passing through `cert.pem`. Re-issue or run enrollment with
`--tls-mode webpki`:

```bash
agbridge enroll --gateway wss://gw.example.com/ --token et_... --tls-mode webpki
```

### `409 Conflict: target daemon "lab01" not yet enrolled`

Bridge enrollment requires the target daemon to be enrolled first. Complete
Step 2 on the daemon host, then re-run the bridge `enroll` command (a `409`
pre-check failure does **not** burn your one-shot bridge token).

### Daemon never reaches `handshake ok`

- Run `agbridge doctor` (with `--state-dir /home/<service-user>/.config/agbridge` for root-installed system services) to isolate DNS, TCP, TLS, cert-pin, or HTTP issues.
- Check `/var/log/agbridge/audit.jsonl` on the gateway for `auth_failed` or `daemon_offline` events.
- To revoke a device and reload the running gateway:

  ```bash
  sudo /usr/local/bin/agbridge gateway-revoke --config /etc/agbridge/gateway.yaml --name lab01
  sudo systemctl reload agbridge   # sends SIGHUP to reload gateway.yaml + gateway-state.json
  ```

### `exceeds_max_size` or `not_found` on writes

- `cat`, `write`, and `edit` enforce a 10 MiB inline cap. Use `cat --offset N --limit N` or `get` for larger reads, and `put` for larger uploads (up to 1 GiB).
- `write` requires the remote parent directory to exist (`not_found` if missing); `put` creates missing remote parent directories automatically.

### State Locations

| Role | Default Files |
|---|---|
| daemon (user install) | `~/.config/agbridge/state.json`, `daemon_noise.key` |
| daemon (`sudo` root install) | `/home/<service-user>/.config/agbridge/state.json`, `daemon_noise.key` |
| bridge (Linux / macOS) | `~/.config/agbridge/state.json`, `bridge_noise.key` |
| bridge (Windows) | `%USERPROFILE%\.config\agbridge\state.json`, `bridge_noise.key` |
| gateway (`gateway-setup.sh`) | `/etc/agbridge/gateway.yaml`, `gateway-state.json`, `tokens.json`, `/var/log/agbridge/audit.jsonl` |

## Going Further

- [README](README.md): architecture, security model, and CLI reference.
- [AGENTS.md](AGENTS.md): detailed AI assistant playbook, `--json` schemas, and token-saving recipes.
- [ROADMAP](ROADMAP.md): shipped work and known next items.
- `agbridge --help`: command and flag reference.
