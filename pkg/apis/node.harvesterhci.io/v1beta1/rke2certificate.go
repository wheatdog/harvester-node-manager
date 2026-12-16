package v1beta1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// RKE2CertificateRotationName is the name of the singleton.
	RKE2CertificateRotationName = "cluster"
	// AutoRequestIDPrefix marks requests written by auto-rotation.
	AutoRequestIDPrefix = "auto-"
	// MaxRotationHistory is the number of finished batches kept in status.history.
	MaxRotationHistory = 10
)

// ---------------------------------------------------------------------------
// RKE2CertificateRotation (cluster-scoped singleton "cluster")
// ---------------------------------------------------------------------------

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:resource:shortName=rke2certrotation,scope=Cluster
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="PHASE",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="SCOPE",type=string,JSONPath=`.status.currentRotation.scope`
// +kubebuilder:printcolumn:name="REQUEST-ID",type=string,JSONPath=`.status.currentRotation.requestID`
// +kubebuilder:printcolumn:name="CURRENT-NODE",type=string,JSONPath=`.status.currentRotation.currentNode.name`
// +kubebuilder:printcolumn:name="LAST-RESULT",type=string,JSONPath=`.status.history[0].result`
// +kubebuilder:printcolumn:name="AGE",type=date,JSONPath=`.metadata.creationTimestamp`

type RKE2CertificateRotation struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              RKE2CertificateRotationSpec   `json:"spec,omitempty"`
	Status            RKE2CertificateRotationStatus `json:"status,omitempty"`
}

type RKE2CertificateRotationSpec struct {
	// +optional
	Request *RotationRequest `json:"request,omitempty"`
}

type RotationScope string

const (
	RotationScopeCluster RotationScope = "Cluster"
	RotationScopeNode    RotationScope = "Node"
)

type RotationRequest struct {
	// RequestID is chosen by the client; a value different from
	// status.observedRequestID makes the request pending.
	RequestID string `json:"requestID"`
	// +kubebuilder:validation:Enum=Cluster;Node
	Scope RotationScope `json:"scope"`
	// Required for Node, empty for Cluster.
	// +optional
	NodeNames []string `json:"nodeNames,omitempty"`
}

type RotationPhase string

const (
	RotationPhaseIdle     RotationPhase = "Idle"
	RotationPhaseRotating RotationPhase = "Rotating"
)

type RotationResult string

const (
	RotationResultSucceeded          RotationResult = "Succeeded"
	RotationResultPartiallySucceeded RotationResult = "PartiallySucceeded"
	RotationResultInterrupted        RotationResult = "Interrupted"
	RotationResultFailed             RotationResult = "Failed"
)

type SkipReason string

const (
	SkipReasonGone        SkipReason = "Gone"
	SkipReasonUnreachable SkipReason = "Unreachable"
)

// ConditionAutoRotationSuspended is set after a Failed batch.
const ConditionAutoRotationSuspended = "AutoRotationSuspended"

type RKE2CertificateRotationStatus struct {
	// Phase is Rotating while a batch runs, else Idle. The result of the last
	// batch is history[0].result.
	// +optional
	// +kubebuilder:validation:Enum=Idle;Rotating
	Phase RotationPhase `json:"phase,omitempty"`
	// ObservedRequestID is the last request the controller started.
	// +optional
	ObservedRequestID string `json:"observedRequestID,omitempty"`
	// CurrentRotation is the running batch; nil unless phase is Rotating.
	// +optional
	CurrentRotation *CurrentRotation `json:"currentRotation,omitempty"`
	// History holds finished batches, newest first, at most MaxRotationHistory.
	// +optional
	History []RotationHistoryEntry `json:"history,omitempty"`
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

type NodeRef struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

type SkippedNode struct {
	Name   string     `json:"name"`
	Reason SkipReason `json:"reason"`
}

type CurrentRotation struct {
	BatchID     string        `json:"batchID"`
	RequestID   string        `json:"requestID"`
	Scope       RotationScope `json:"scope"`
	TargetNodes []NodeRef     `json:"targetNodes,omitempty"`
	// +optional
	CurrentNode *NodeRef `json:"currentNode,omitempty"`
	// +optional
	CurrentNodeStartTime *metav1.Time `json:"currentNodeStartTime,omitempty"`
	// RotatedNodes are the targets that finished their rotation and are healthy again.
	// +optional
	RotatedNodes []string      `json:"rotatedNodes,omitempty"`
	SkippedNodes []SkippedNode `json:"skippedNodes,omitempty"`
	StartTime    metav1.Time   `json:"startTime"`
}

type RotationHistoryEntry struct {
	RequestID       string         `json:"requestID"`
	BatchID         string         `json:"batchID"`
	Scope           RotationScope  `json:"scope"`
	Result          RotationResult `json:"result"`
	RotatedNodes    []string       `json:"rotatedNodes,omitempty"`
	FailedNode      string         `json:"failedNode,omitempty"`
	SkippedNodes    []SkippedNode  `json:"skippedNodes,omitempty"`
	NotStartedNodes []string       `json:"notStartedNodes,omitempty"`
	Message         string         `json:"message,omitempty"`
	StartTime       metav1.Time    `json:"startTime"`
	CompletionTime  metav1.Time    `json:"completionTime"`
}

// ---------------------------------------------------------------------------
// RKE2Certificate (cluster-scoped, one per node, status only)
// ---------------------------------------------------------------------------

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:resource:shortName=rke2cert,scope=Cluster
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="EARLIEST-EXPIRY",type=string,JSONPath=`.status.earliestExpirationTime`
// +kubebuilder:printcolumn:name="CA-EXPIRY",type=string,JSONPath=`.status.caEarliestExpirationTime`
// +kubebuilder:printcolumn:name="ROTATION",type=string,JSONPath=`.status.rotation.state`
// +kubebuilder:printcolumn:name="LAST-ROTATED",type=string,JSONPath=`.status.rotation.lastRotatedTime`
// +kubebuilder:printcolumn:name="AGE",type=date,JSONPath=`.metadata.creationTimestamp`

type RKE2Certificate struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Status            RKE2CertificateStatus `json:"status,omitempty"`
}

type NodeRotationState string

const (
	NodeRotationRotating  NodeRotationState = "Rotating"
	NodeRotationSucceeded NodeRotationState = "Succeeded"
	NodeRotationFailed    NodeRotationState = "Failed"
)

type RKE2CertificateStatus struct {
	// +optional
	EarliestExpirationTime *metav1.Time `json:"earliestExpirationTime,omitempty"`
	// +optional
	CAEarliestExpirationTime *metav1.Time `json:"caEarliestExpirationTime,omitempty"`
	// +optional
	LastScanTime *metav1.Time `json:"lastScanTime,omitempty"`
	// +optional
	Rotation *NodeRotationStatus `json:"rotation,omitempty"`
	// +optional
	Certificates []CertificateInfo `json:"certificates,omitempty"`
}

type NodeRotationStatus struct {
	BatchID   string            `json:"batchID"`
	RequestID string            `json:"requestID"`
	State     NodeRotationState `json:"state"`
	// +optional
	Message string `json:"message,omitempty"`
	// +optional
	LastRotatedTime *metav1.Time `json:"lastRotatedTime,omitempty"`
	// RestartTime is when the agent started RKE2 again, by the node's clock.
	// The controller compares it with the restart time of this node's
	// control-plane pods, which uses the same clock.
	// +optional
	RestartTime *metav1.Time `json:"restartTime,omitempty"`
}

type CertificateInfo struct {
	Service   string      `json:"service"`
	Filename  string      `json:"filename"`
	Subject   string      `json:"subject"`
	Issuer    string      `json:"issuer"`
	IsCA      bool        `json:"isCA"`
	Usages    []string    `json:"usages,omitempty"`
	NotBefore metav1.Time `json:"notBefore"`
	NotAfter  metav1.Time `json:"notAfter"`
}
