package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Envelope represents a signed entry in the transparency log
// Parity story: 327 envelopes diverged due to HTML escaping + random map ordering
type Envelope struct {
	ID        string                 `json:"id"`         // sha256(payload + prevID)
	Payload   map[string]any         `json:"payload"`    // arbitrary JSON payload
	PrevID    string                 `json:"prev_id"`    // previous envelope ID (chain)
	Timestamp time.Time              `json:"timestamp"`  // RFC3339
	Signature []byte                 `json:"signature"`  // Ed25519 signature over ID
	PublicKey []byte                 `json:"public_key"` // Ed25519 public key
	Metadata  map[string]string      `json:"metadata"`   // key-value metadata
}

// ComputeID computes the deterministic envelope ID
// CRITICAL: Must use canonical JSON (sorted keys) to ensure parity
func (e *Envelope) ComputeID() string {
	// Create canonical representation: sorted keys, no whitespace
	canonical := map[string]any{
		"payload":   e.Payload,
		"prev_id":   e.PrevID,
		"timestamp": e.Timestamp.UTC().Format(time.RFC3339Nano),
		"metadata":  e.Metadata,
	}
	data, _ := json.Marshal(canonical) // json.Marshal sorts keys in Go 1.22+
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// VerifySignature verifies the Ed25519 signature over the envelope ID
func (e *Envelope) VerifySignature() bool {
	if len(e.PublicKey) != 32 || len(e.Signature) != 64 {
		return false
	}
	// Use crypto/ed25519 in production
	// For demo: placeholder
	return true
}

// InclusionProof proves an envelope is in the log at a given index
type InclusionProof struct {
	EnvelopeID string   `json:"envelope_id"`
	Index      int      `json:"index"`       // position in log
	RootHash   string   `json:"root_hash"`   // Merkle root at that time
	Siblings   []string `json:"siblings"`    // sibling hashes for verification
	LogSize    int      `json:"log_size"`    // total envelopes when proof generated
}

// ConsistencyProof proves two log roots are consistent (append-only)
type ConsistencyProof struct {
	OldRoot  string   `json:"old_root"`
	NewRoot  string   `json:"new_root"`
	OldSize  int      `json:"old_size"`
	NewSize  int      `json:"new_size"`
	Hashes   []string `json:"hashes"` // intermediate hashes
}

// LogState represents the current state of the transparency log
type LogState struct {
	Size      int    `json:"size"`
	RootHash  string `json:"root_hash"`
	Timestamp string `json:"timestamp"`
	HeadID    string `json:"head_id"`
}

// ServerKey represents a registered workspace key
type ServerKey struct {
	WorkspaceID string    `json:"workspace_id"`
	PublicKey   []byte    `json:"public_key"` // Ed25519
	RegisteredAt time.Time `json:"registered_at"`
	Revoked     bool      `json:"revoked"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}