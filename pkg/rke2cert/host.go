package rke2cert

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	// HostRoot is the host's root filesystem as seen from the privileged pod.
	HostRoot = "/host/proc/1/root"
	// hostMountNS is the host mount namespace, used to run host binaries.
	hostMountNS = "/host/proc/1/ns/mnt"

	RKE2DataDir = "/var/lib/rancher/rke2"

	UnitServer = "rke2-server.service"
	UnitAgent  = "rke2-agent.service"

	systemdName  = "org.freedesktop.systemd1"
	systemdPath  = "/org/freedesktop/systemd1"
	systemdMgr   = "org.freedesktop.systemd1.Manager"
	jobRemovedSg = systemdMgr + ".JobRemoved"
)

// Host abstracts everything the rotation needs from the host so that the
// rotation flow can be unit tested.
type Host interface {
	// DataDir is the RKE2 data directory as readable from this process.
	DataDir() string
	// Unit is the RKE2 systemd unit of this node (rke2-server or rke2-agent).
	Unit() string
	StopUnit(ctx context.Context, unit string) error
	// StartUnit returns once systemd reports the start job done.
	StartUnit(ctx context.Context, unit string) error
	// RotateCerts runs `rke2 certificate rotate` on the host.
	RotateCerts(ctx context.Context) error
	// ArmSafetyTimer schedules `systemctl start <unit>` after the given delay.
	ArmSafetyTimer(ctx context.Context, batchID, unit string, after time.Duration) error
	CancelSafetyTimer(ctx context.Context, batchID string) error
	// PruneBackups removes old tls-<timestamp> backup dirs, keeping the newest.
	PruneBackups() error
}

// SystemHost is the Host backed by the node's systemd (D-Bus) and the host
// mount namespace.
type SystemHost struct{}

func NewSystemHost() *SystemHost { return &SystemHost{} }

func (SystemHost) DataDir() string { return filepath.Join(HostRoot, RKE2DataDir) }

// Unit is rke2-server on nodes that have a server tls directory, else rke2-agent.
func (h SystemHost) Unit() string {
	if _, err := os.Stat(filepath.Join(h.DataDir(), "server", "tls")); err == nil {
		return UnitServer
	}
	return UnitAgent
}

func (SystemHost) StopUnit(ctx context.Context, unit string) error {
	return systemdJob(ctx, "StopUnit", unit, "replace")
}

func (SystemHost) StartUnit(ctx context.Context, unit string) error {
	return systemdJob(ctx, "StartUnit", unit, "replace")
}

// systemdJob calls Manager.<method>(unit, args...) and waits for its JobRemoved signal.
func systemdJob(ctx context.Context, method, unit string, args ...any) error {
	conn, err := dbus.SystemBus() // shared connection: do not close
	if err != nil {
		return fmt.Errorf("connect system bus: %w", err)
	}
	if err := conn.AddMatchSignal(
		dbus.WithMatchInterface(systemdMgr),
		dbus.WithMatchMember("JobRemoved"),
	); err != nil {
		return err
	}
	defer func() {
		_ = conn.RemoveMatchSignal(dbus.WithMatchInterface(systemdMgr), dbus.WithMatchMember("JobRemoved"))
	}()
	signals := make(chan *dbus.Signal, 64)
	conn.Signal(signals)
	defer conn.RemoveSignal(signals)

	var job dbus.ObjectPath
	call := conn.Object(systemdName, systemdPath).CallWithContext(ctx, systemdMgr+"."+method, 0, append([]any{unit}, args...)...)
	if err := call.Store(&job); err != nil {
		return fmt.Errorf("%s %s: %w", method, unit, err)
	}
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s %s: %w", method, unit, ctx.Err())
		case s := <-signals:
			if s.Name != jobRemovedSg || len(s.Body) < 4 {
				continue
			}
			if p, _ := s.Body[1].(dbus.ObjectPath); p != job {
				continue
			}
			if result, _ := s.Body[3].(string); result != "done" {
				return fmt.Errorf("%s %s: job result %q", method, unit, result)
			}
			return nil
		}
	}
}

func hostExec(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{"--mount=" + hostMountNS, "--"}, args...)
	out, err := exec.CommandContext(ctx, "nsenter", full...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// rke2Paths are where the rke2 binary lives on the host: Harvester installs it
// under /opt/rke2, which is not on the PATH of the nsenter'd process.
var rke2Paths = []string{"/opt/rke2/bin/rke2", "/usr/local/bin/rke2", "/usr/bin/rke2"}

func rke2Binary() string {
	for _, p := range rke2Paths {
		if _, err := os.Stat(filepath.Join(HostRoot, p)); err == nil {
			return p
		}
	}
	return "rke2"
}

func (SystemHost) RotateCerts(ctx context.Context) error {
	_, err := hostExec(ctx, rke2Binary(), "certificate", "rotate")
	return err
}

func timerUnit(batchID string) string { return "rke2-rotate-" + batchID }

type dbusProp struct {
	Name  string
	Value dbus.Variant
}

type dbusAux struct {
	Name  string
	Props []dbusProp
}

type dbusExec struct {
	Path   string
	Argv   []string
	Ignore bool
}

// ArmSafetyTimer creates a transient timer + service on the host through D-Bus
// (systemd-run via nsenter cannot reach the bus from the pod's PID namespace).
// The service runs `systemctl start <unit>` once, after the delay. An earlier
// timer of the same batch is replaced.
func (h SystemHost) ArmSafetyTimer(ctx context.Context, batchID, unit string, after time.Duration) error {
	_ = h.CancelSafetyTimer(ctx, batchID)
	name := timerUnit(batchID)
	props := []dbusProp{
		{"Description", dbus.MakeVariant("harvester RKE2 rotation safety timer")},
		{"OnActiveSec", dbus.MakeVariant(uint64(after / time.Microsecond))},
		{"RemainAfterElapse", dbus.MakeVariant(false)},
	}
	aux := []dbusAux{{Name: name + ".service", Props: []dbusProp{
		{"Type", dbus.MakeVariant("oneshot")},
		{"ExecStart", dbus.MakeVariant([]dbusExec{{Path: "/usr/bin/systemctl", Argv: []string{"systemctl", "start", unit}}})},
	}}}
	return systemdJob(ctx, "StartTransientUnit", name+".timer", "fail", props, aux)
}

// CancelSafetyTimer stops the batch's timer. A timer that no longer exists is not an error.
func (SystemHost) CancelSafetyTimer(ctx context.Context, batchID string) error {
	err := systemdJob(ctx, "StopUnit", timerUnit(batchID)+".timer", "replace")
	if err != nil && strings.Contains(err.Error(), "not loaded") {
		return nil
	}
	return err
}

// PruneBackups keeps only the newest tls-<timestamp> directory under server/ and agent/.
func (h SystemHost) PruneBackups() error {
	var firstErr error
	for _, parent := range []string{"server", "agent"} {
		dir := filepath.Join(h.DataDir(), parent)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var backups []string
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), "tls-") {
				backups = append(backups, e.Name())
			}
		}
		sort.Strings(backups) // timestamp suffix sorts chronologically
		for i := 0; i+1 < len(backups); i++ {
			if err := os.RemoveAll(filepath.Join(dir, backups[i])); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
