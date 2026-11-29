#!/usr/bin/env bash
# Offline platform-selection, fail-closed checksum, and gateway-setup checks.
set -euo pipefail
scripts_dir="$(cd "$(dirname "$0")" && pwd)"
script="${1:-$scripts_dir/install.sh}"
gateway_script="$scripts_dir/gateway-setup.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/mock"
cat > "$work/payload" <<'PAYLOAD'
#!/usr/bin/env bash
if [ "${1:-}" = "--help" ]; then
  echo "agbridge fixture help"
  exit 0
fi
if [ "${1:-}" = "cert" ] && [ "${2:-}" = "gen" ]; then
  out="."
  shift 2
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --out) out="$2"; shift 2 ;;
      --cn|--days) shift 2 ;;
      *) shift ;;
    esac
  done
  mkdir -p "$out"
  printf 'CERT\n' > "$out/cert.pem"
  chmod 0600 "$out/cert.pem"
  printf 'KEY\n' > "$out/key.pem"
  chmod 0600 "$out/key.pem"
  printf 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n' > "$out/pin.txt"
  chmod 0644 "$out/pin.txt"
  exit 0
fi
echo "fixture"
PAYLOAD
chmod +x "$work/payload"
export FIXTURE_PAYLOAD="$work/payload"
export FIXTURE_SHA="$(sha256sum "$FIXTURE_PAYLOAD" | awk '{print $1}')"

cat > "$work/mock/uname" <<'MOCK'
#!/usr/bin/env bash
case "$1" in
  -s) printf '%s\n' "$FIXTURE_OS" ;;
  -m) printf '%s\n' "$FIXTURE_ARCH" ;;
  *) exit 1 ;;
esac
MOCK
cat > "$work/mock/curl" <<'MOCK'
#!/usr/bin/env bash
set -eu
url=''
out=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --connect-timeout|--speed-time|--speed-limit) shift 2 ;;
    http*) url="$1"; shift ;;
    *) shift ;;
  esac
done
case "$url" in
  */SHA256SUMS)
    if [ "${MOCK_FAIL_SUMS:-0}" = "1" ]; then
      exit 22
    fi
    if [ "${MOCK_OMIT_ASSET:-0}" = "1" ]; then
      printf '%s  other-asset\n' "$FIXTURE_SHA" > "$out"
    elif [ "${MOCK_BAD_SHA:-0}" = "1" ]; then
      printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$EXPECTED_ASSET" > "$out"
    else
      printf '%s  %s\n' "$FIXTURE_SHA" "$EXPECTED_ASSET" > "$out"
    fi
    ;;
  */"$EXPECTED_ASSET") cp "$FIXTURE_PAYLOAD" "$out" ;;
  *) echo "unexpected download: $url" >&2; exit 1 ;;
esac
MOCK
chmod +x "$work/mock/uname" "$work/mock/curl"

check() {
  local os="$1" arch="$2" processor="$3" native="$4" expected="$5"
  local destination="$work/install $os $arch $native"
  if env PATH="$work/mock:$PATH" VERSION=v-test INSTALL_DIR="$destination" \
      FIXTURE_OS="$os" FIXTURE_ARCH="$arch" EXPECTED_ASSET="$expected" \
      PROCESSOR_ARCHITECTURE="$processor" PROCESSOR_ARCHITEW6432="$native" \
      bash "$script" > "$work/log" 2>&1; then
    if [ "$expected" = unsupported ]; then
      echo "unexpected success for $os/$arch" >&2
      exit 1
    fi
  else
    if [ "$expected" = unsupported ]; then
      grep -q 'unsupported' "$work/log"
      echo "PASS rejected $os/$arch"
      return
    fi
    cat "$work/log" >&2
    exit 1
  fi
  local installed=agbridge
  case "$expected" in *.exe) installed=agbridge.exe ;; esac
  cmp "$FIXTURE_PAYLOAD" "$destination/$installed"
  grep -q 'SHA-256 verified' "$work/log"
  echo "PASS $os/$arch -> $expected"
}

check Linux x86_64 '' '' agbridge-linux-amd64
check Linux aarch64 '' '' agbridge-linux-arm64
check Darwin x86_64 '' '' agbridge-darwin-amd64
check Darwin arm64 '' '' agbridge-darwin-arm64
check MINGW64_NT-10.0 x86_64 AMD64 '' agbridge-windows-amd64.exe
check MINGW64_NT-10.0 x86_64 AMD64 ARM64 agbridge-windows-arm64.exe
check MINGW32_NT-10.0 i686 x86 AMD64 agbridge-windows-amd64.exe
check MSYS_NT-10.0 x86_64 '' '' agbridge-windows-amd64.exe
check CYGWIN_NT-10.0 aarch64 '' '' agbridge-windows-arm64.exe
# WSL is Linux even when Windows architecture variables are inherited.
check Linux x86_64 ARM64 ARM64 agbridge-linux-amd64
check FreeBSD x86_64 '' '' unsupported
check Linux riscv64 '' '' unsupported
check MINGW32_NT-10.0 i686 x86 '' unsupported

# --- S-6 fail-closed checksum verification tests ---

# 1. SHA256SUMS download failure must fail closed.
dest_fail_sums="$work/fail-sums"
if env PATH="$work/mock:$PATH" VERSION=v-test INSTALL_DIR="$dest_fail_sums" \
    FIXTURE_OS=Linux FIXTURE_ARCH=x86_64 EXPECTED_ASSET=agbridge-linux-amd64 \
    MOCK_FAIL_SUMS=1 bash "$script" > "$work/log" 2>&1; then
  echo "expected failure when SHA256SUMS download fails" >&2
  exit 1
fi
if [ -e "$dest_fail_sums/agbridge" ]; then
  echo "binary must not be installed when SHA256SUMS download fails" >&2
  exit 1
fi
grep -q 'SHA256SUMS' "$work/log"
echo "PASS fail-closed on SHA256SUMS download failure"

# 2. Missing asset in SHA256SUMS must fail closed.
dest_omit_asset="$work/omit-asset"
if env PATH="$work/mock:$PATH" VERSION=v-test INSTALL_DIR="$dest_omit_asset" \
    FIXTURE_OS=Linux FIXTURE_ARCH=x86_64 EXPECTED_ASSET=agbridge-linux-amd64 \
    MOCK_OMIT_ASSET=1 bash "$script" > "$work/log" 2>&1; then
  echo "expected failure when target asset is missing from SHA256SUMS" >&2
  exit 1
fi
if [ -e "$dest_omit_asset/agbridge" ]; then
  echo "binary must not be installed when asset missing from SHA256SUMS" >&2
  exit 1
fi
grep -q 'missing or invalid SHA-256' "$work/log"
echo "PASS fail-closed on missing SHA256SUMS entry"

# 3. Checksum mismatch must fail closed.
dest_bad_sha="$work/bad-sha"
if env PATH="$work/mock:$PATH" VERSION=v-test INSTALL_DIR="$dest_bad_sha" \
    FIXTURE_OS=Linux FIXTURE_ARCH=x86_64 EXPECTED_ASSET=agbridge-linux-amd64 \
    MOCK_BAD_SHA=1 bash "$script" > "$work/log" 2>&1; then
  echo "expected failure on SHA-256 mismatch" >&2
  exit 1
fi
if [ -e "$dest_bad_sha/agbridge" ]; then
  echo "binary must not be installed on SHA-256 mismatch" >&2
  exit 1
fi
grep -q 'checksum mismatch' "$work/log"
echo "PASS fail-closed on SHA-256 mismatch"

# 4. Missing both sha256sum and shasum must fail closed (unless AGBRIDGE_INSECURE_SKIP_CHECKSUM=1).
mkdir -p "$work/mock_nohash"
ln -s "$work/mock/uname" "$work/mock_nohash/uname"
ln -s "$work/mock/curl" "$work/mock_nohash/curl"
for tool in bash sh env tr awk sed grep wc mktemp rm cp cmp mkdir install head cat chmod date dirname pwd stat; do
  if tool_path="$(type -P "$tool" 2>/dev/null)" && [ -n "$tool_path" ]; then
    ln -sf "$tool_path" "$work/mock_nohash/$tool"
  fi
done

dest_nohash="$work/no-hash"
if env PATH="$work/mock_nohash" VERSION=v-test INSTALL_DIR="$dest_nohash" \
    FIXTURE_OS=Linux FIXTURE_ARCH=x86_64 EXPECTED_ASSET=agbridge-linux-amd64 \
    bash "$script" > "$work/log" 2>&1; then
  echo "expected failure when neither sha256sum nor shasum is installed" >&2
  exit 1
fi
if [ -e "$dest_nohash/agbridge" ]; then
  echo "binary must not be installed when checksum tools are missing" >&2
  exit 1
fi
grep -q 'neither sha256sum nor shasum' "$work/log"
echo "PASS fail-closed when sha256sum and shasum are missing"

# 5. Explicit AGBRIDGE_INSECURE_SKIP_CHECKSUM=1 allows bypass with loud warning.
dest_skip="$work/skip-checksum"
env PATH="$work/mock_nohash" VERSION=v-test INSTALL_DIR="$dest_skip" \
    FIXTURE_OS=Linux FIXTURE_ARCH=x86_64 EXPECTED_ASSET=agbridge-linux-amd64 \
    AGBRIDGE_INSECURE_SKIP_CHECKSUM=1 \
    bash "$script" > "$work/log" 2>&1
cmp "$FIXTURE_PAYLOAD" "$dest_skip/agbridge"
grep -q 'WARNING: AGBRIDGE_INSECURE_SKIP_CHECKSUM=1' "$work/log"
echo "PASS AGBRIDGE_INSECURE_SKIP_CHECKSUM=1 bypass emits warning"

# --- U-1 gateway-setup.sh offline path, user, permission, and unit tests ---

mkdir -p "$work/gwmock" "$work/root-bin"
STATE_LOG="$work/gw-ops.log"
export STATE_LOG

cat > "$work/gwmock/id" <<'MOCK'
#!/usr/bin/env bash
if [ "${1:-}" = "-u" ] && [ "${2:-}" = "" ]; then
  echo 0
  exit 0
fi
if [ "${1:-}" = "-u" ] && [ "${2:-}" = "agbridge" ]; then
  if [ -f "$MOCK_USER_DB" ] && grep -qx "user:agbridge" "$MOCK_USER_DB"; then
    echo 999
    exit 0
  fi
  exit 1
fi
exec /usr/bin/id "$@"
MOCK

cat > "$work/gwmock/getent" <<'MOCK'
#!/usr/bin/env bash
if [ "${1:-}" = "group" ] && [ "${2:-}" = "agbridge" ]; then
  if [ -f "$MOCK_USER_DB" ] && grep -qx "group:agbridge" "$MOCK_USER_DB"; then
    echo "agbridge:x:999:"
    exit 0
  fi
  exit 2
fi
exit 2
MOCK

cat > "$work/gwmock/groupadd" <<'MOCK'
#!/usr/bin/env bash
echo "groupadd $*" >> "$STATE_LOG"
echo "group:agbridge" >> "$MOCK_USER_DB"
MOCK

cat > "$work/gwmock/useradd" <<'MOCK'
#!/usr/bin/env bash
echo "useradd $*" >> "$STATE_LOG"
echo "user:agbridge" >> "$MOCK_USER_DB"
MOCK

cat > "$work/gwmock/chown" <<'MOCK'
#!/usr/bin/env bash
echo "chown $*" >> "$STATE_LOG"
MOCK

cat > "$work/gwmock/systemctl" <<'MOCK'
#!/usr/bin/env bash
echo "systemctl $*" >> "$STATE_LOG"
if [ "${1:-}" = "is-active" ]; then
  exit 0
fi
MOCK

cat > "$work/gwmock/sleep" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK

chmod +x "$work/gwmock/id" "$work/gwmock/getent" "$work/gwmock/groupadd" \
         "$work/gwmock/useradd" "$work/gwmock/chown" "$work/gwmock/systemctl" "$work/gwmock/sleep"

# Case A: agbridge exists in /root/bin (on PATH), /usr/local/bin/agbridge missing, --no-systemd.
cp "$FIXTURE_PAYLOAD" "$work/root-bin/agbridge"
chmod 0755 "$work/root-bin/agbridge"
gw_a="$work/gw-case-a"
: > "$STATE_LOG"
MOCK_USER_DB="$gw_a/users.db"
mkdir -p "$gw_a"
: > "$MOCK_USER_DB"

env PATH="$work/gwmock:$work/root-bin:$work/mock:$PATH" \
    MOCK_USER_DB="$MOCK_USER_DB" \
    INSTALL_DIR="$gw_a/usr/local/bin" \
    CONFIG_DIR="$gw_a/etc/agbridge" \
    STATE_DIR="$gw_a/var/lib/agbridge" \
    LOG_DIR="$gw_a/var/log/agbridge" \
    SYSTEMD_DIR="$gw_a/etc/systemd/system" \
    bash "$gateway_script" --domain gw.example.test --port 8443 --no-systemd > "$work/gw-a.log" 2>&1

cmp "$FIXTURE_PAYLOAD" "$gw_a/usr/local/bin/agbridge"
[ -x "$gw_a/usr/local/bin/agbridge" ]
grep -q 'groupadd --system agbridge' "$STATE_LOG"
grep -q 'useradd --system --gid agbridge' "$STATE_LOG"
grep -q "chown -R agbridge:agbridge $gw_a/etc/agbridge $gw_a/var/lib/agbridge $gw_a/var/log/agbridge" "$STATE_LOG"

perm_of() {
  stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}
[ "$(perm_of "$gw_a/etc/agbridge")" = "750" ]
[ "$(perm_of "$gw_a/var/lib/agbridge")" = "750" ]
[ "$(perm_of "$gw_a/var/log/agbridge")" = "750" ]
[ "$(perm_of "$gw_a/etc/agbridge/key.pem")" = "600" ]
[ "$(perm_of "$gw_a/etc/agbridge/gateway.yaml")" = "600" ]
[ "$(perm_of "$gw_a/etc/agbridge/cert.pem")" = "644" ]
[ "$(perm_of "$gw_a/etc/agbridge/pin.txt")" = "644" ]
echo "PASS gateway-setup.sh --no-systemd copies PATH binary to INSTALL_DIR and sets agbridge user/perms"

# Case B: agbridge NOT on PATH + systemd enabled -> installs via install.sh to INSTALL_DIR and writes User=agbridge unit.
gw_b="$work/gw-case-b"
: > "$STATE_LOG"
MOCK_USER_DB="$gw_b/users.db"
mkdir -p "$gw_b"
: > "$MOCK_USER_DB"

# Build a clean PATH without any pre-existing agbridge binary.
mkdir -p "$work/gw_sysbin"
for tool in bash sh env uname id getent groupadd useradd chown systemctl sleep tr awk sed grep wc mktemp rm cp cmp mkdir install head cat sha256sum shasum date chmod dirname pwd stat; do
  if [ -x "$work/gwmock/$tool" ]; then
    ln -sf "$work/gwmock/$tool" "$work/gw_sysbin/$tool"
  elif [ -x "$work/mock/$tool" ]; then
    ln -sf "$work/mock/$tool" "$work/gw_sysbin/$tool"
  elif tool_path="$(type -P "$tool" 2>/dev/null)" && [ -n "$tool_path" ]; then
    ln -sf "$tool_path" "$work/gw_sysbin/$tool"
  fi
done
ln -sf "$work/mock/curl" "$work/gw_sysbin/curl"
ln -sf "$work/mock/uname" "$work/gw_sysbin/uname"

env PATH="$work/gw_sysbin" \
    VERSION=v-test \
    FIXTURE_OS=Linux FIXTURE_ARCH=x86_64 EXPECTED_ASSET=agbridge-linux-amd64 \
    MOCK_USER_DB="$MOCK_USER_DB" \
    AGBRIDGE_INSTALL_SCRIPT="$script" \
    INSTALL_DIR="$gw_b/usr/local/bin" \
    CONFIG_DIR="$gw_b/etc/agbridge" \
    STATE_DIR="$gw_b/var/lib/agbridge" \
    LOG_DIR="$gw_b/var/log/agbridge" \
    SYSTEMD_DIR="$gw_b/etc/systemd/system" \
    bash "$gateway_script" --domain gw.example.test --port 443 > "$work/gw-b.log" 2>&1

cmp "$FIXTURE_PAYLOAD" "$gw_b/usr/local/bin/agbridge"
unit_file="$gw_b/etc/systemd/system/agbridge.service"
[ -f "$unit_file" ]
grep -q "^User=agbridge$" "$unit_file"
grep -q "^Group=agbridge$" "$unit_file"
grep -q "^ExecStart=$gw_b/usr/local/bin/agbridge gateway " "$unit_file"
if grep -q "DynamicUser=true" "$unit_file"; then
  echo "DynamicUser=true must not appear in agbridge.service" >&2
  exit 1
fi
echo "PASS gateway-setup.sh installs via install.sh to INSTALL_DIR and renders User=agbridge systemd unit"
