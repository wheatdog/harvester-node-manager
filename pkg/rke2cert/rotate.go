package rke2cert

import (
	"context"
	"fmt"
	"strings"
	"time"

	nodev1 "github.com/harvester/node-manager/pkg/apis/node.harvesterhci.io/v1beta1"
)

const (
	// AgentDeadline is how long after pickup (by the node's clock) the agent may
	// still stop RKE2 or run the rotation. It is two minutes inside the
	// controller's per-node deadline.
	AgentDeadline = 8 * time.Minute
	// SafetyTimerGrace is how long after the agent deadline the safety timer fires.
	SafetyTimerGrace = time.Minute
	// startTimeout bounds the final unit start, which runs past the agent deadline.
	startTimeout = 5 * time.Minute
)

// Result is the outcome of one rotation on this node.
type Result struct {
	State   nodev1.NodeRotationState
	Message string
	// Certs is the inventory scanned after the rotation (nil if the scan failed).
	Certs []nodev1.CertificateInfo
	// RestartTime is when RKE2 was started again; zero if it was never started.
	RestartTime time.Time
}

// Rotate runs the HEP's node rotation: stop RKE2, rotate, always start, re-scan.
// pickupTime is when this agent picked the batch up, by the node's clock. The
// host is never touched after the agent deadline except to start RKE2.
func Rotate(ctx context.Context, h Host, batchID string, pickupTime, now time.Time) Result {
	deadline := pickupTime.Add(AgentDeadline)
	if !now.Before(deadline) {
		return Result{State: nodev1.NodeRotationFailed, Message: "agent deadline passed before the rotation started; RKE2 was not touched"}
	}
	unit := h.Unit()
	before, _ := Scan(h.DataDir())

	// Armed before stopping RKE2: if this process dies in between, nothing else brings it back.
	if err := h.ArmSafetyTimer(ctx, batchID, unit, time.Until(deadline.Add(SafetyTimerGrace))); err != nil {
		return Result{State: nodev1.NodeRotationFailed, Message: fmt.Sprintf("arm safety timer: %v; RKE2 was not touched", err)}
	}

	var problems []string
	failed := false
	runCtx, cancel := context.WithDeadline(ctx, deadline)
	stopErr := h.StopUnit(runCtx, unit)
	if stopErr != nil {
		failed = true
		problems = append(problems, fmt.Sprintf("stop %s: %v", unit, stopErr))
	} else if err := h.RotateCerts(runCtx); err != nil {
		failed = true
		problems = append(problems, fmt.Sprintf("rotate: %v", err))
	}
	cancel()

	// Always start, whether or not the steps above worked, and even past the deadline.
	startCtx, cancelStart := context.WithTimeout(context.WithoutCancel(ctx), startTimeout)
	defer cancelStart()
	restartTime := time.Now()
	startErr := h.StartUnit(startCtx, unit)
	if startErr != nil {
		failed = true
		problems = append(problems, fmt.Sprintf("start %s: %v (node needs manual attention)", unit, startErr))
	}

	after, scanErr := Scan(h.DataDir())
	if scanErr != nil {
		problems = append(problems, fmt.Sprintf("scan: %v", scanErr))
	}
	if startErr == nil {
		// Only cancel the timer once RKE2 is up; otherwise leave it as the safety net.
		if err := h.CancelSafetyTimer(ctx, batchID); err != nil {
			problems = append(problems, fmt.Sprintf("cancel safety timer: %v", err))
		}
	}
	if err := h.PruneBackups(); err != nil {
		problems = append(problems, fmt.Sprintf("prune backups: %v", err))
	}

	if scanErr != nil || (!failed && !AllLeavesReissued(before, after)) {
		failed = true
		if scanErr == nil {
			problems = append(problems, "not every leaf certificate was reissued")
		}
	}
	if !time.Now().Before(deadline) {
		problems = append(problems, "agent deadline exceeded")
	}
	res := Result{Certs: after, State: nodev1.NodeRotationSucceeded, Message: strings.Join(problems, "; "), RestartTime: restartTime}
	if failed {
		res.State = nodev1.NodeRotationFailed
	}
	return res
}

// Recover handles a rotation this node reported as Rotating before the agent
// restarted: it makes sure RKE2 runs, cancels the batch's safety timer, and
// always reports Failed, because the rotation's outcome is unknown.
func Recover(ctx context.Context, h Host, batchID string) Result {
	unit := h.Unit()
	problems := []string{"the agent restarted during the rotation"}

	startCtx, cancelStart := context.WithTimeout(ctx, startTimeout)
	defer cancelStart()
	restartTime := time.Now()
	if err := h.StartUnit(startCtx, unit); err != nil {
		problems = append(problems, fmt.Sprintf("start %s: %v (node needs manual attention)", unit, err))
	} else if err := h.CancelSafetyTimer(ctx, batchID); err != nil {
		problems = append(problems, fmt.Sprintf("cancel safety timer: %v", err))
	}
	certs, err := Scan(h.DataDir())
	if err != nil {
		problems = append(problems, fmt.Sprintf("scan: %v", err))
	}
	return Result{State: nodev1.NodeRotationFailed, Message: strings.Join(problems, "; "), Certs: certs, RestartTime: restartTime}
}
