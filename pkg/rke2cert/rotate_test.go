package rke2cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	nodev1 "github.com/harvester/node-manager/pkg/apis/node.harvesterhci.io/v1beta1"
)

func writeCert(t *testing.T, path, cn string, isCA bool, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
}

func TestScan(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeCert(t, filepath.Join(dir, "server/tls/server-ca.crt"), "ca", true, now.Add(-time.Hour), now.Add(3000*time.Hour))
	writeCert(t, filepath.Join(dir, "server/tls/serving-kube-apiserver.crt"), "api", false, now.Add(-time.Hour), now.Add(100*time.Hour))
	writeCert(t, filepath.Join(dir, "server/tls/etcd/server-client.crt"), "etcd", false, now.Add(-time.Hour), now.Add(200*time.Hour))
	writeCert(t, filepath.Join(dir, "agent/client-kubelet.crt"), "kubelet", false, now.Add(-time.Hour), now.Add(50*time.Hour))
	// must be ignored: backup dirs and nested agent dirs
	writeCert(t, filepath.Join(dir, "server/tls-123/old.crt"), "old", false, now.Add(-time.Hour), now.Add(time.Hour))
	writeCert(t, filepath.Join(dir, "agent/containerd/x.crt"), "x", false, now.Add(-time.Hour), now.Add(time.Hour))

	infos, err := Scan(dir)
	require.NoError(t, err)
	require.Len(t, infos, 4)
	leaf, ca := Expirations(infos)
	require.WithinDuration(t, now.Add(50*time.Hour), leaf.Time, time.Second)
	require.WithinDuration(t, now.Add(3000*time.Hour), ca.Time, time.Second)

	empty, err := Scan(t.TempDir())
	require.NoError(t, err)
	require.Empty(t, empty)
}

// fakeHost records calls; RotateCerts reissues the leaf certs like RKE2 does on start.
type fakeHost struct {
	t         *testing.T
	dir       string
	calls     []string
	stopErr   error
	rotateErr error
	startErr  error
	armErr    error
	reissue   bool
	hang      bool
}

func (f *fakeHost) DataDir() string { return f.dir }
func (f *fakeHost) Unit() string    { return UnitServer }
func (f *fakeHost) StopUnit(_ context.Context, u string) error {
	f.calls = append(f.calls, "stop")
	return f.stopErr
}
func (f *fakeHost) StartUnit(_ context.Context, u string) error {
	f.calls = append(f.calls, "start")
	if f.startErr == nil && f.reissue {
		now := time.Now()
		writeCert(f.t, filepath.Join(f.dir, "server/tls/serving-kube-apiserver.crt"), "api", false, now, now.Add(8760*time.Hour))
	}
	return f.startErr
}
func (f *fakeHost) RotateCerts(ctx context.Context) error {
	f.calls = append(f.calls, "rotate")
	if f.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	return f.rotateErr
}
func (f *fakeHost) ArmSafetyTimer(context.Context, string, string, time.Duration) error {
	f.calls = append(f.calls, "arm")
	return f.armErr
}
func (f *fakeHost) CancelSafetyTimer(context.Context, string) error {
	f.calls = append(f.calls, "cancel")
	return nil
}
func (f *fakeHost) PruneBackups() error { f.calls = append(f.calls, "prune"); return nil }

func newFake(t *testing.T) *fakeHost {
	dir := t.TempDir()
	now := time.Now()
	writeCert(t, filepath.Join(dir, "server/tls/server-ca.crt"), "ca", true, now.Add(-time.Hour), now.Add(3000*time.Hour))
	writeCert(t, filepath.Join(dir, "server/tls/serving-kube-apiserver.crt"), "api", false, now.Add(-100*time.Hour), now.Add(10*time.Hour))
	return &fakeHost{t: t, dir: dir, reissue: true}
}

func TestRotate(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name      string
		mutate    func(*fakeHost)
		start     time.Duration // age of currentNodeStartTime
		wantState nodev1.NodeRotationState
		wantCalls []string
		wantMsg   string
	}{
		{"success", func(*fakeHost) {}, 0, nodev1.NodeRotationSucceeded,
			[]string{"arm", "stop", "rotate", "start", "cancel", "prune"}, ""},
		{"rotate fails: still starts", func(f *fakeHost) { f.rotateErr = boom }, 0, nodev1.NodeRotationFailed,
			[]string{"arm", "stop", "rotate", "start", "cancel", "prune"}, "rotate: boom"},
		{"stop fails: no rotate, still starts", func(f *fakeHost) { f.stopErr = boom }, 0, nodev1.NodeRotationFailed,
			[]string{"arm", "stop", "start", "cancel", "prune"}, "stop rke2-server.service: boom"},
		{"start fails: timer kept", func(f *fakeHost) { f.startErr = boom }, 0, nodev1.NodeRotationFailed,
			[]string{"arm", "stop", "rotate", "start", "prune"}, "manual attention"},
		{"certs not reissued", func(f *fakeHost) { f.reissue = false }, 0, nodev1.NodeRotationFailed,
			[]string{"arm", "stop", "rotate", "start", "cancel", "prune"}, "not every leaf"},
		{"deadline already passed: host untouched", func(*fakeHost) {}, 9 * time.Minute, nodev1.NodeRotationFailed,
			nil, "deadline passed"},
		{"safety timer fails: RKE2 untouched", func(f *fakeHost) { f.armErr = boom }, 0, nodev1.NodeRotationFailed,
			[]string{"arm"}, "arm safety timer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t)
			tt.mutate(f)
			now := time.Now()
			res := Rotate(context.Background(), f, "b1", now.Add(-tt.start), now)
			require.Equal(t, tt.wantState, res.State, res.Message)
			require.Equal(t, tt.wantCalls, f.calls)
			require.Contains(t, res.Message, tt.wantMsg)
			started := len(tt.wantCalls) > 0 && tt.wantCalls[len(tt.wantCalls)-1] != "arm"
			require.Equal(t, started, !res.RestartTime.IsZero(), "restartTime set iff RKE2 was started")
		})
	}
}

func TestRecover(t *testing.T) {
	t.Run("starts RKE2, cancels the timer, reports Failed", func(t *testing.T) {
		f := newFake(t)
		res := Recover(context.Background(), f, "b1")
		require.Equal(t, nodev1.NodeRotationFailed, res.State)
		require.Equal(t, []string{"start", "cancel"}, f.calls)
		require.Contains(t, res.Message, "agent restarted")
		require.False(t, res.RestartTime.IsZero())
		require.NotEmpty(t, res.Certs)
	})
	t.Run("start fails: timer kept", func(t *testing.T) {
		f := newFake(t)
		f.startErr = errors.New("boom")
		res := Recover(context.Background(), f, "b1")
		require.Equal(t, nodev1.NodeRotationFailed, res.State)
		require.Equal(t, []string{"start"}, f.calls)
		require.Contains(t, res.Message, "manual attention")
	})
}

func TestRotateHangKilledAtDeadline(t *testing.T) {
	f := newFake(t)
	f.hang = true
	now := time.Now()
	// 100ms left of the 8m agent deadline
	res := Rotate(context.Background(), f, "b1", now.Add(-AgentDeadline+100*time.Millisecond), now)
	require.Equal(t, nodev1.NodeRotationFailed, res.State)
	require.Equal(t, []string{"arm", "stop", "rotate", "start", "cancel", "prune"}, f.calls)
	require.Contains(t, res.Message, "agent deadline exceeded")
}
