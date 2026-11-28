package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const daemonSystemdServiceName = "agbridge-daemon.service"

// defaultServiceUserCandidates are common cloud/distro default login
// accounts. When enroll runs as root and no --service-user is given, the
// daemon runs as the first of these that exists (daemon refuses root).
var defaultServiceUserCandidates = []string{
	"ubuntu", "ec2-user", "centos", "debian", "rocky",
	"almalinux", "fedora", "admin", "cloud-user", "opc", "azureuser",
}

// serviceUser is a resolved non-root account the daemon service runs as.
type serviceUser struct {
	Name  string
	Home  string
	Group string
	UID   int
	GID   int
}

// userLookup abstracts account resolution so the detection logic is
// unit-testable without touching the real /etc/passwd.
type userLookup interface {
	byName(string) (*serviceUser, error)
	byUID(int) (*serviceUser, error)
}

// resolveServiceUser picks the non-root account the system service runs
// as: an explicit name if given, else the first known cloud/distro
// default that exists, else the UID-1000 account, else an error. It
// never creates a user.
func resolveServiceUser(explicit string, lk userLookup) (*serviceUser, error) {
	if explicit != "" {
		u, err := lk.byName(explicit)
		if err != nil {
			return nil, fmt.Errorf("--service-user %q: %w", explicit, err)
		}
		if u.UID == 0 {
			return nil, errors.New("--service-user must not be root (the daemon refuses to run as root)")
		}
		return u, nil
	}
	for _, name := range defaultServiceUserCandidates {
		if u, err := lk.byName(name); err == nil && u.UID != 0 {
			return u, nil
		}
	}
	if u, err := lk.byUID(1000); err == nil && u.UID != 0 {
		return u, nil
	}
	return nil, errors.New("could not detect a non-root service user; pass --service-user <name>")
}

// daemonServicePlan is the resolved intent for installing the daemon
// service, computed BEFORE state is written so the state dir can be
// placed where the service user can actually reach it.
type daemonServicePlan struct {
	System   bool         // true → system service (root); false → --user service
	User     *serviceUser // system mode: the run-as account
	StateDir string       // effective state dir to write + point the unit at
}

// planDaemonService decides how the daemon service will be installed and
// where its state should live, given the enroll euid, the --service-user
// flag, the requested state dir, and whether --state-dir was explicit.
func planDaemonService(euid int, serviceUserFlag, stateDir string, stateDirExplicit bool, lk userLookup) (daemonServicePlan, error) {
	if euid == 0 {
		u, err := resolveServiceUser(serviceUserFlag, lk)
		if err != nil {
			return daemonServicePlan{System: true}, err
		}
		p := daemonServicePlan{System: true, User: u, StateDir: stateDir}
		if !stateDirExplicit {
			p.StateDir = filepath.Join(u.Home, ".config", "agbridge")
		}
		return p, nil
	}
	return daemonServicePlan{System: false, StateDir: stateDir}, nil
}

// osUserLookup is the production userLookup backed by os/user.
type osUserLookup struct{}

func (osUserLookup) byName(name string) (*serviceUser, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	return toServiceUser(u)
}

func (osUserLookup) byUID(uid int) (*serviceUser, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return nil, err
	}
	return toServiceUser(u)
}

func toServiceUser(u *user.User) (*serviceUser, error) {
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil, fmt.Errorf("parse gid %q: %w", u.Gid, err)
	}
	group := u.Gid
	if g, err := user.LookupGroupId(u.Gid); err == nil {
		group = g.Name
	}
	return &serviceUser{Name: u.Username, Home: u.HomeDir, Group: group, UID: uid, GID: gid}, nil
}

// daemonServiceResult reports what the install attempt did.
type daemonServiceResult struct {
	Name        string // unit name
	UnitPath    string
	Mode        string // "system" | "user"
	ServiceUser string // system mode: the account the daemon runs as
	OK          bool
	Err         error
}

// renderSystemUnit builds a hardened system-level unit that runs the daemon
// as a non-root User=. exePath/stateDir are systemd-quoted.
func renderSystemUnit(exePath, stateDir string, u *serviceUser) (string, error) {
	if strings.ContainsAny(exePath, "\r\n") || strings.ContainsAny(stateDir, "\r\n") {
		return "", errors.New("paths cannot contain newlines")
	}
	return fmt.Sprintf(`[Unit]
Description=agbridge daemon
Documentation=https://github.com/pw0rld/agbridge
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
ExecStart=%s daemon --state-dir %s
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=true
LockPersonality=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`, u.Name, u.Group, systemdQuoteArg(exePath), systemdQuoteArg(stateDir)), nil
}

// renderUserUnit builds a hardened --user unit (no User= or PrivateTmp= line;
// runs under the invoking user's systemd manager).
func renderUserUnit(exePath, stateDir string) (string, error) {
	if strings.ContainsAny(exePath, "\r\n") || strings.ContainsAny(stateDir, "\r\n") {
		return "", errors.New("paths cannot contain newlines")
	}
	return fmt.Sprintf(`[Unit]
Description=agbridge daemon
Documentation=https://github.com/pw0rld/agbridge
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s daemon --state-dir %s
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=true
LockPersonality=true

[Install]
WantedBy=default.target
`, systemdQuoteArg(exePath), systemdQuoteArg(stateDir)), nil
}

func systemdQuoteArg(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, `%`, `%%`)
	return `"` + s + `"`
}

// installDaemonService installs and starts a systemd unit for the daemon
// according to a plan computed by planDaemonService.
func installDaemonService(ctx context.Context, stateDir string, plan daemonServicePlan, planErr error) daemonServiceResult {
	res := daemonServiceResult{Name: daemonSystemdServiceName}
	if plan.System {
		res.Mode = "system"
	} else {
		res.Mode = "user"
	}
	if planErr != nil {
		res.Err = planErr
		return res
	}
	if runtime.GOOS != "linux" {
		res.Err = errors.New("systemd service install is only supported on Linux")
		return res
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		res.Err = errors.New("systemctl not found")
		return res
	}
	exe, err := os.Executable()
	if err != nil {
		res.Err = fmt.Errorf("resolve executable: %w", err)
		return res
	}
	if exe, err = filepath.Abs(exe); err != nil {
		res.Err = fmt.Errorf("resolve executable: %w", err)
		return res
	}
	if stateDir, err = filepath.Abs(stateDir); err != nil {
		res.Err = fmt.Errorf("resolve state dir: %w", err)
		return res
	}

	if plan.System {
		return setupSystemService(ctx, res, exe, stateDir, plan.User)
	}
	return setupUserService(ctx, res, exe, stateDir)
}

func setupSystemService(ctx context.Context, res daemonServiceResult, exe, stateDir string, u *serviceUser) daemonServiceResult {
	res.Mode = "system"
	if u == nil {
		res.Err = errors.New("no service user resolved")
		return res
	}
	res.ServiceUser = u.Name
	unit, err := renderSystemUnit(exe, stateDir, u)
	if err != nil {
		res.Err = err
		return res
	}
	if err := chownStateTree(stateDir, u); err != nil {
		res.Err = fmt.Errorf("chown %s to %s: %w", stateDir, u.Name, err)
		return res
	}
	res.UnitPath = filepath.Join("/etc/systemd/system", daemonSystemdServiceName)
	if err := os.WriteFile(res.UnitPath, []byte(unit), 0o644); err != nil {
		res.Err = fmt.Errorf("write %s: %w", res.UnitPath, err)
		return res
	}
	if out, err := runSystemctl(ctx, "daemon-reload"); err != nil {
		res.Err = fmt.Errorf("systemctl daemon-reload: %w%s", err, commandOutputSuffix(out))
		return res
	}
	if out, err := runSystemctl(ctx, "enable", "--now", daemonSystemdServiceName); err != nil {
		res.Err = fmt.Errorf("systemctl enable --now: %w%s", err, commandOutputSuffix(out))
		return res
	}
	res.OK = true
	return res
}

func setupUserService(ctx context.Context, res daemonServiceResult, exe, stateDir string) daemonServiceResult {
	res.Mode = "user"
	unit, err := renderUserUnit(exe, stateDir)
	if err != nil {
		res.Err = err
		return res
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		res.Err = fmt.Errorf("resolve home directory: %w", err)
		return res
	}
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		res.Err = fmt.Errorf("create %s: %w", unitDir, err)
		return res
	}
	res.UnitPath = filepath.Join(unitDir, daemonSystemdServiceName)
	if err := os.WriteFile(res.UnitPath, []byte(unit), 0o644); err != nil {
		res.Err = fmt.Errorf("write %s: %w", res.UnitPath, err)
		return res
	}
	if out, err := runUserSystemctl(ctx, "daemon-reload"); err != nil {
		res.Err = fmt.Errorf("systemctl --user daemon-reload: %w%s", err, commandOutputSuffix(out))
		return res
	}
	if out, err := runUserSystemctl(ctx, "enable", "--now", daemonSystemdServiceName); err != nil {
		res.Err = fmt.Errorf("systemctl --user enable --now: %w%s", err, commandOutputSuffix(out))
		return res
	}
	res.OK = true
	return res
}

// ensureNoSymlinkPath inspects EVERY component of stateDir from the root
// downward (regardless of whether stateDir lies inside or outside u.Home)
// and refuses if any existing path component is a symbolic link.
func ensureNoSymlinkPath(stateDir string) error {
	abs, err := filepath.Abs(stateDir)
	if err != nil {
		return err
	}
	clean := filepath.Clean(abs)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	sep := string(os.PathSeparator)
	cur := vol + sep
	for _, part := range strings.Split(strings.TrimPrefix(rest, sep), sep) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to use state dir: %q is a symlink", cur)
		}
	}
	return nil
}

// ensureNoSymlinkBelowHome refuses if any existing path component of
// stateDir below home is a symlink, and when stateDir is outside home,
// enforces full component checks via ensureNoSymlinkPath (S-6).
func ensureNoSymlinkBelowHome(stateDir, home string) error {
	dir := filepath.Clean(stateDir)
	if home == "" {
		return ensureNoSymlinkPath(dir)
	}
	cleanHome := strings.TrimRight(filepath.Clean(home), string(os.PathSeparator))
	if dir == cleanHome {
		fi, err := os.Lstat(dir)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to use state dir: %q is a symlink", dir)
		}
		return nil
	}
	prefix := cleanHome + string(os.PathSeparator)
	if !strings.HasPrefix(dir, prefix) {
		return ensureNoSymlinkPath(dir)
	}
	rel := strings.TrimPrefix(dir, prefix)
	cur := cleanHome
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to use state dir: %q is a symlink", cur)
		}
	}
	return nil
}

// mkdirAllNoSymlink creates each missing directory component step-by-step,
// verifying via Lstat/O_NOFOLLOW at every component that no symlink exists.
func mkdirAllNoSymlink(stateDir string, perm os.FileMode) error {
	abs, err := filepath.Abs(stateDir)
	if err != nil {
		return err
	}
	clean := filepath.Clean(abs)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	sep := string(os.PathSeparator)
	cur := vol + sep
	for _, part := range strings.Split(strings.TrimPrefix(rest, sep), sep) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if !os.IsNotExist(err) {
				return err
			}
			if mkErr := os.Mkdir(cur, perm); mkErr != nil && !os.IsExist(mkErr) {
				return mkErr
			}
			fi, err = os.Lstat(cur)
			if err != nil {
				return err
			}
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to use state dir: %q is a symlink", cur)
		}
		if !fi.IsDir() {
			return fmt.Errorf("refusing to use state dir: %q is not a directory", cur)
		}
	}
	return nil
}

// ensureNoSymlinkTree walks root without following symlinks and rejects any
// symbolic link at or inside root.
func ensureNoSymlinkTree(root string) error {
	fi, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink in state tree: %q", root)
	}
	if !fi.IsDir() {
		return fmt.Errorf("state dir %q is not a directory", root)
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink in state tree: %q", p)
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink in state tree: %q", p)
		}
		return nil
	})
}

func chownRecursiveNoFollow(root string, uid, gid int) error {
	if err := ensureNoSymlinkTree(root); err != nil {
		return err
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to chown symlink %q", p)
		}
		return chownPathNoFollow(p, uid, gid)
	})
}

// chownStateTree gives the service user ownership of the state dir (its
// state.json + keys) and of any parent dirs under the user's home that
// were created as root, rejecting symlinks across every component and inside
// the state tree without following symlinks (S-6).
func chownStateTree(stateDir string, u *serviceUser) error {
	if u == nil {
		return errors.New("nil service user")
	}
	cleanStateDir, err := filepath.Abs(stateDir)
	if err != nil {
		return err
	}
	cleanStateDir = filepath.Clean(cleanStateDir)
	if err := ensureNoSymlinkPath(cleanStateDir); err != nil {
		return err
	}
	if err := chownRecursiveNoFollow(cleanStateDir, u.UID, u.GID); err != nil {
		return err
	}
	if u.Home == "" {
		return nil
	}
	cleanHome := strings.TrimRight(filepath.Clean(u.Home), string(os.PathSeparator))
	prefix := cleanHome + string(os.PathSeparator)
	for p := filepath.Dir(cleanStateDir); strings.HasPrefix(p, prefix); p = filepath.Dir(p) {
		if err := chownDirNoFollow(p, u.UID, u.GID); err != nil {
			return err
		}
	}
	return nil
}

func runSystemctl(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
}

func runUserSystemctl(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "systemctl", append([]string{"--user"}, args...)...).CombinedOutput()
}

func commandOutputSuffix(out []byte) string {
	msg := strings.TrimSpace(string(out))
	if msg == "" {
		return ""
	}
	return ": " + msg
}

// printDaemonServiceResult writes a human summary + next steps.
func printDaemonServiceResult(w io.Writer, stateDir string, res daemonServiceResult, attempted bool) {
	if attempted && res.OK && res.Mode == "system" {
		fmt.Fprintf(w, "✓ Installed system service %s (runs as user %q)\n", res.Name, res.ServiceUser)
		fmt.Fprintf(w, "✓ Unit: %s\n\n", res.UnitPath)
		fmt.Fprintf(w, "Useful commands:\n")
		fmt.Fprintf(w, "  systemctl status %s\n", res.Name)
		fmt.Fprintf(w, "  journalctl -u %s -f\n", res.Name)
		fmt.Fprintf(w, "\nRuns on boot and survives logout. Change the user with --service-user.\n")
		return
	}
	if attempted && res.OK && res.Mode == "user" {
		fmt.Fprintf(w, "✓ Installed user service %s\n", res.Name)
		fmt.Fprintf(w, "✓ Unit: %s\n\n", res.UnitPath)
		fmt.Fprintf(w, "Keep it running after logout/reboot:\n")
		fmt.Fprintf(w, "  sudo loginctl enable-linger $USER\n\n")
		fmt.Fprintf(w, "Useful commands:\n")
		fmt.Fprintf(w, "  systemctl --user status %s\n", res.Name)
		fmt.Fprintf(w, "  journalctl --user -u %s -f\n", res.Name)
		return
	}
	if attempted && res.Err != nil {
		fmt.Fprintf(w, "⚠ Could not install the systemd service: %v\n\n", res.Err)
	}
	fmt.Fprintf(w, "Start the daemon manually:\n")
	fmt.Fprintf(w, "  agbridge daemon --state-dir %s\n", shellQuoteArg(stateDir))
}

func shellQuoteArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
