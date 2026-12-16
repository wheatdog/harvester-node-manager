package rke2cert

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/harvester/node-manager/pkg/rke2cert"

	"github.com/stretchr/testify/require"

	nodev1 "github.com/harvester/node-manager/pkg/apis/node.harvesterhci.io/v1beta1"
)

func rotating(name, uid, batch string) *nodev1.RKE2CertificateRotation {
	return &nodev1.RKE2CertificateRotation{Status: nodev1.RKE2CertificateRotationStatus{
		Phase: nodev1.RotationPhaseRotating,
		CurrentRotation: &nodev1.CurrentRotation{
			BatchID:     batch,
			CurrentNode: &nodev1.NodeRef{Name: name, UID: uid},
		},
	}}
}

func certWith(batch string, state nodev1.NodeRotationState) *nodev1.RKE2Certificate {
	return &nodev1.RKE2Certificate{Status: nodev1.RKE2CertificateStatus{
		Rotation: &nodev1.NodeRotationStatus{BatchID: batch, State: state},
	}}
}

func TestPickup(t *testing.T) {
	idle := rotating("n1", "u1", "b1")
	idle.Status.Phase = nodev1.RotationPhaseIdle
	noNode := rotating("n1", "u1", "b1")
	noNode.Status.CurrentRotation.CurrentNode = nil

	tests := []struct {
		name string
		rot  *nodev1.RKE2CertificateRotation
		cert *nodev1.RKE2Certificate
		want bool
	}{
		{"named, no cert yet", rotating("n1", "u1", "b1"), nil, true},
		{"named, no rotation report", rotating("n1", "u1", "b1"), &nodev1.RKE2Certificate{}, true},
		{"named, older batch reported", rotating("n1", "u1", "b2"), certWith("b1", nodev1.NodeRotationSucceeded), true},
		{"same batch already Succeeded", rotating("n1", "u1", "b1"), certWith("b1", nodev1.NodeRotationSucceeded), false},
		{"same batch already Failed", rotating("n1", "u1", "b1"), certWith("b1", nodev1.NodeRotationFailed), false},
		{"same batch Rotating (restart): not retried here", rotating("n1", "u1", "b1"), certWith("b1", nodev1.NodeRotationRotating), false},
		{"other node", rotating("n2", "u2", "b1"), nil, false},
		{"same name, different UID (re-joined)", rotating("n1", "uX", "b1"), nil, false},
		{"phase idle", idle, nil, false},
		{"no current node", noNode, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, pickup("n1", "u1", tt.rot, tt.cert) != nil)
		})
	}
}

func TestNeedsHeal(t *testing.T) {
	require.True(t, needsHeal("n1", "n1", nil), "own object deleted")
	require.False(t, needsHeal("n1", "n1", &nodev1.RKE2Certificate{}), "own object exists")
	require.False(t, needsHeal("n1", "n2", nil), "another node's object deleted")
}

func TestNeedsRecovery(t *testing.T) {
	require.Nil(t, needsRecovery(nil, ""), "no object")
	require.Nil(t, needsRecovery(&nodev1.RKE2Certificate{}, ""), "no rotation report")
	require.Nil(t, needsRecovery(certWith("b1", nodev1.NodeRotationSucceeded), ""), "finished")
	require.Nil(t, needsRecovery(certWith("b1", nodev1.NodeRotationRotating), "b2"), "this process picked up a batch")
	require.NotNil(t, needsRecovery(certWith("b1", nodev1.NodeRotationRotating), ""), "left Rotating by a previous process")
}

func TestRotationReport(t *testing.T) {
	now := metav1.NewTime(time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC))
	earlier := metav1.NewTime(now.Add(-time.Hour))
	prev := &nodev1.NodeRotationStatus{LastRotatedTime: &earlier}
	restart := now.Add(-time.Minute)

	ok := rotationReport(prev, "b1", "r1", rke2cert.Result{State: nodev1.NodeRotationSucceeded, RestartTime: restart}, now)
	require.Equal(t, &now, ok.LastRotatedTime)
	require.True(t, ok.RestartTime.Time.Equal(restart))

	failed := rotationReport(prev, "b1", "r1", rke2cert.Result{State: nodev1.NodeRotationFailed}, now)
	require.Equal(t, &earlier, failed.LastRotatedTime, "a failure keeps the last rotation time")
	require.Nil(t, failed.RestartTime, "RKE2 was never started")
}
