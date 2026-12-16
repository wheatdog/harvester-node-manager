// Package rke2cert is the node agent half of RKE2 certificate rotation: it
// publishes this node's RKE2Certificate inventory and, when the master
// controller names this node in RKE2CertificateRotation/cluster, rotates it.
package rke2cert

import (
	"context"
	"sync"
	"time"

	ctlcorev1 "github.com/rancher/wrangler/v3/pkg/generated/controllers/core/v1"
	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"

	nodev1 "github.com/harvester/node-manager/pkg/apis/node.harvesterhci.io/v1beta1"
	ctlnode "github.com/harvester/node-manager/pkg/generated/controllers/node.harvesterhci.io/v1beta1"
	"github.com/harvester/node-manager/pkg/rke2cert"
)

const (
	HandlerName  = "harvester-rke2cert-handler"
	ScanInterval = 30 * time.Minute
	// reportRetry is the pause between attempts to write a report while the API is unavailable.
	reportRetry = 5 * time.Second
)

type Controller struct {
	ctx      context.Context
	nodeName string
	host     rke2cert.Host

	rotations ctlnode.RKE2CertificateRotationController
	certs     ctlnode.RKE2CertificateController
	nodes     ctlcorev1.NodeController

	// mu serializes host work on this node: scans, rotations, recovery.
	mu sync.Mutex
	// pickMu guards inflight. It is separate from mu so that the handler never
	// waits for a running rotation.
	pickMu   sync.Mutex
	inflight string // batchID picked up by this process
}

func Register(ctx context.Context, nodeName string, host rke2cert.Host,
	rotations ctlnode.RKE2CertificateRotationController,
	certs ctlnode.RKE2CertificateController,
	nodes ctlcorev1.NodeController) *Controller {
	c := &Controller{ctx: ctx, nodeName: nodeName, host: host, rotations: rotations, certs: certs, nodes: nodes}
	rotations.OnChange(ctx, HandlerName, c.onRotationChange)
	// OnChange, not OnRemove: OnRemove adds a finalizer, which would block the
	// garbage collector when the node is removed and this agent is gone.
	certs.OnChange(ctx, HandlerName+"-cert", c.onCertChange)
	go c.scanLoop()
	return c
}

// pickup returns the batch this node must act on, or nil. The node is addressed
// by name and UID so a re-joined node with the same hostname never acts on it,
// and a batch this node already reported on is never retried.
func pickup(nodeName string, nodeUID string, rot *nodev1.RKE2CertificateRotation, cert *nodev1.RKE2Certificate) *nodev1.CurrentRotation {
	cur := rot.Status.CurrentRotation
	if rot.Status.Phase != nodev1.RotationPhaseRotating || cur == nil || cur.CurrentNode == nil {
		return nil
	}
	if cur.CurrentNode.Name != nodeName || cur.CurrentNode.UID != nodeUID {
		return nil
	}
	if cert != nil && cert.Status.Rotation != nil && cert.Status.Rotation.BatchID == cur.BatchID {
		return nil
	}
	return cur
}

// needsHeal reports whether the handler was called for the deletion of this
// node's RKE2Certificate (wrangler passes a nil object for a deleted key).
func needsHeal(nodeName, key string, cert *nodev1.RKE2Certificate) bool {
	return key == nodeName && cert == nil
}

// onCertChange recreates this node's RKE2Certificate when someone deletes it,
// as long as the Node still exists (otherwise the garbage collector removed it
// on purpose). The object only holds scan results, so a rescan rebuilds it.
func (c *Controller) onCertChange(key string, cert *nodev1.RKE2Certificate) (*nodev1.RKE2Certificate, error) {
	if !needsHeal(c.nodeName, key, cert) {
		return cert, nil
	}
	if _, err := c.nodes.Cache().Get(c.nodeName); err != nil {
		if apierrors.IsNotFound(err) {
			return cert, nil
		}
		return cert, err
	}
	logrus.Infof("RKE2Certificate/%s was deleted, recreating it", c.nodeName)
	go c.scanOnce() // may wait for a running rotation, which recreates it with its own report
	return cert, nil
}

func (c *Controller) onRotationChange(_ string, rot *nodev1.RKE2CertificateRotation) (*nodev1.RKE2CertificateRotation, error) {
	if rot == nil || rot.DeletionTimestamp != nil || rot.Name != nodev1.RKE2CertificateRotationName {
		return rot, nil
	}
	node, err := c.nodes.Cache().Get(c.nodeName)
	if err != nil {
		return rot, err
	}
	cert, err := c.certs.Cache().Get(c.nodeName)
	if err != nil && !apierrors.IsNotFound(err) {
		return rot, err
	}
	cur := pickup(c.nodeName, string(node.UID), rot, cert)
	if cur == nil {
		return rot, nil
	}

	c.pickMu.Lock()
	if c.inflight == cur.BatchID {
		c.pickMu.Unlock()
		return rot, nil
	}
	c.inflight = cur.BatchID
	c.pickMu.Unlock()

	go c.rotate(node, cur.DeepCopy(), time.Now())
	return rot, nil
}

func (c *Controller) pickedUp() string {
	c.pickMu.Lock()
	defer c.pickMu.Unlock()
	return c.inflight
}

// rotate runs the rotation. pickup is when the batch was picked up, by this
// node's clock; the agent deadline counts from it.
func (c *Controller) rotate(node *corev1.Node, cur *nodev1.CurrentRotation, pickup time.Time) {
	c.mu.Lock() // no inventory scan while the services restart
	defer c.mu.Unlock()
	log := logrus.WithFields(logrus.Fields{"batchID": cur.BatchID, "requestID": cur.RequestID})

	// Report Rotating before touching the host; if that fails, leave the host alone.
	if err := c.updateStatus(node, func(s *nodev1.RKE2CertificateStatus) {
		s.Rotation = &nodev1.NodeRotationStatus{BatchID: cur.BatchID, RequestID: cur.RequestID, State: nodev1.NodeRotationRotating}
	}, 6); err != nil {
		log.Errorf("report Rotating: %v; not rotating", err)
		return
	}

	log.Info("rotating RKE2 certificates")
	res := rke2cert.Rotate(c.ctx, c.host, cur.BatchID, pickup, time.Now())
	log.Infof("rotation finished: %s %s", res.State, res.Message)
	c.report(node, cur.BatchID, cur.RequestID, res)
}

// report writes the result of a rotation. The API can be briefly down after a
// rotation on a single control-plane cluster, so it retries until accepted.
func (c *Controller) report(node *corev1.Node, batchID, requestID string, res rke2cert.Result) {
	_ = c.updateStatus(node, func(s *nodev1.RKE2CertificateStatus) {
		applyInventory(s, res.Certs)
		s.Rotation = rotationReport(s.Rotation, batchID, requestID, res, metav1.Now())
	}, 0)
}

func rotationReport(prev *nodev1.NodeRotationStatus, batchID, requestID string, res rke2cert.Result, now metav1.Time) *nodev1.NodeRotationStatus {
	r := &nodev1.NodeRotationStatus{BatchID: batchID, RequestID: requestID, State: res.State, Message: res.Message}
	if res.State == nodev1.NodeRotationSucceeded {
		r.LastRotatedTime = &now
	} else if prev != nil {
		r.LastRotatedTime = prev.LastRotatedTime
	}
	if !res.RestartTime.IsZero() {
		t := metav1.NewTime(res.RestartTime)
		r.RestartTime = &t
	}
	return r
}

// needsRecovery returns the batch this node left Rotating, unless this process
// has picked up a batch already (then that rotation owns the status).
func needsRecovery(cert *nodev1.RKE2Certificate, pickedUp string) *nodev1.NodeRotationStatus {
	if cert == nil || cert.Status.Rotation == nil || cert.Status.Rotation.State != nodev1.NodeRotationRotating {
		return nil
	}
	if pickedUp != "" {
		return nil
	}
	return cert.Status.Rotation
}

// recoverInterrupted runs once at agent start. A Rotating status left by a
// previous agent process would otherwise stay forever. It waits for the API
// without holding mu.
func (c *Controller) recoverInterrupted() {
	var cert *nodev1.RKE2Certificate
	for {
		var err error
		cert, err = c.certs.Get(c.nodeName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return
		}
		if err == nil {
			break
		}
		logrus.Warnf("rke2cert recovery: get RKE2Certificate/%s: %v", c.nodeName, err)
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(reportRetry):
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	rot := needsRecovery(cert, c.pickedUp())
	if rot == nil {
		return
	}
	node, err := c.nodes.Get(c.nodeName, metav1.GetOptions{})
	if err != nil {
		logrus.Warnf("rke2cert recovery: get node: %v", err)
		return
	}
	logrus.WithField("batchID", rot.BatchID).Warn("found an interrupted rotation, starting RKE2 and reporting Failed")
	res := rke2cert.Recover(c.ctx, c.host, rot.BatchID)
	c.report(node, rot.BatchID, rot.RequestID, res)
}

func (c *Controller) scanLoop() {
	t := time.NewTicker(ScanInterval)
	defer t.Stop()
	c.recoverInterrupted()
	for {
		c.scanOnce()
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *Controller) scanOnce() {
	c.mu.Lock()
	defer c.mu.Unlock()
	node, err := c.nodes.Get(c.nodeName, metav1.GetOptions{})
	if err != nil {
		logrus.Warnf("rke2cert scan: get node: %v", err)
		return
	}
	infos, err := rke2cert.Scan(c.host.DataDir())
	if err != nil {
		logrus.Warnf("rke2cert scan: %v", err)
		return
	}
	if err := c.updateStatus(node, func(s *nodev1.RKE2CertificateStatus) { applyInventory(s, infos) }, 3); err != nil {
		logrus.Warnf("rke2cert scan: report: %v", err)
	}
}

func applyInventory(s *nodev1.RKE2CertificateStatus, infos []nodev1.CertificateInfo) {
	if infos == nil {
		return // keep the last known inventory when the re-scan failed
	}
	now := metav1.Now()
	s.Certificates = infos
	s.EarliestExpirationTime, s.CAEarliestExpirationTime = rke2cert.Expirations(infos)
	s.LastScanTime = &now
}

// updateStatus creates this node's RKE2Certificate if missing and applies mutate
// to its status. attempts==0 retries until the controller context ends.
func (c *Controller) updateStatus(node *corev1.Node, mutate func(*nodev1.RKE2CertificateStatus), attempts int) error {
	var err error
	for i := 0; attempts == 0 || i < attempts; i++ {
		if err = c.updateStatusOnce(node, mutate); err == nil {
			return nil
		}
		logrus.Warnf("update RKE2Certificate/%s: %v", c.nodeName, err)
		select {
		case <-c.ctx.Done():
			return c.ctx.Err()
		case <-time.After(reportRetry):
		}
	}
	return err
}

func (c *Controller) updateStatusOnce(node *corev1.Node, mutate func(*nodev1.RKE2CertificateStatus)) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cert, err := c.certs.Get(c.nodeName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			cert, err = c.certs.Create(&nodev1.RKE2Certificate{
				ObjectMeta: metav1.ObjectMeta{
					Name: c.nodeName,
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: "v1", Kind: "Node", Name: node.Name, UID: node.UID,
					}},
				},
			})
		}
		if err != nil {
			return err
		}
		cert = cert.DeepCopy()
		mutate(&cert.Status)
		_, err = c.certs.UpdateStatus(cert)
		return err
	})
}
