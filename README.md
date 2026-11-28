# Transparency Protocol

> **Sigstore-style transparency log with inclusion proofs** — parity stories: 327 envelopes diverged due to HTML escaping, random map ordering.

[![Go](https://img.shields.io/badge/Go-1.22-blue)](https://golang.org/)
[![Ed25519](https://img.shields.io/badge/Ed25519-crypto-green)](https://pkg.go.dev/golang.org/x/crypto/ed25519)
[![Merkle Tree](https://img.shields.io/badge/Merkle_Tree-RFC_6962-orange)](https://datatracker.ietf.org/doc/html/rfc6962)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## The Problem

Agent systems produce audit trails that must be **tamper-evident** and **verifiable**:

```
Agent actions → Log entries → Can anyone verify nothing was removed/modified?
```

Standard logs can be silently truncated or modified.

## The Solution: Transparency Protocol

```
Agent → Signed Envelope → Append-only Log → Merkle Tree → Inclusion Proof → Anyone can verify
```

```mermaid
flowchart LR
    A[Agent action] --> B[Signed envelope Ed25519]
    B --> C[Append-only log with prev_id chain]
    C --> D[Merkle tree root commit]
    D --> E[Inclusion proof: envelope at index N]
    E --> F[Anyone verifies without full log]
    style B fill:#f96,stroke:#333
    style D fill:#f96,stroke:#333
    style F fill:#6f6,stroke:#333,color:#fff
```

**Key properties:**
- **Append-only** — envelopes chained via `prev_id`, Merkle root commits to full history
- **Inclusion proofs** — prove an envelope exists at index N without revealing entire log
- **Consistency proofs** — prove log only grows (no deletion/modification)
- **Server-registered keys** — prevents "first-key-wins" attacks
- **Canonical JSON** — sorted keys, fixed timestamp format for cross-language parity

## Metric

**327 envelopes diverged** between Go and TypeScript implementations during SEIF parity testing, caused by:
1. HTML escaping — Go `json.Marshal` escapes `<` `>` `&`; TypeScript `JSON.stringify` doesn't
2. Random map ordering — Go 1.21 non-deterministic map iteration; 1.22+ sorts keys
3. Timestamp precision — RFC3339 vs RFC3339Nano

**Fix:** Canonical envelope ID computation with sorted keys + RFC3339Nano timestamps.

## Installation

```bash
go mod download
go build -o verify ./cmd/verify
```

## How to run

```bash
# Run interactive demo
go run ./demo

# Verify an envelope inclusion
./verify -prove <envelope_id>

# Verify with existing proof
./verify -verify <envelope_id>

# Generate consistency proof
./verify -consistency -old-size 100 -new-size 150
```

## Core Concepts

### Envelope
Signed log entry with chain linkage:

```go
type Envelope struct {
    ID        string          // sha256(payload + prevID + timestamp + metadata)
    Payload   map[string]any  // arbitrary JSON
    PrevID    string          // previous envelope ID
    Timestamp time.Time       // RFC3339Nano
    Signature []byte          // Ed25519 over ID
    PublicKey []byte          // Ed25519 public key
    Metadata  map[string]string
}
```

### InclusionProof
Proves envelope at index is in log:

```go
type InclusionProof struct {
    EnvelopeID string   // envelope being proven
    Index      int      // position in log
    RootHash   string   // Merkle root at that time
    Siblings   []string // sibling hashes for verification
    LogSize    int      // total envelopes
}
```

### ConsistencyProof
Proves log only appended between two sizes:

```go
type ConsistencyProof struct {
    OldRoot  string
    NewRoot  string
    OldSize  int
    NewSize  int
    Hashes   []string // intermediate hashes
}
```

## CLI Usage

```bash
# Generate inclusion proof for envelope
./verify -prove abc123def456

# Output: JSON InclusionProof for verification
{
  "envelope_id": "abc123def456...",
  "index": 5,
  "root_hash": "merkle_root_hex...",
  "siblings": ["sibling1", "sibling2", ...],
  "log_size": 100
}

# Verify inclusion (requires rebuilt tree)
./verify -verify abc123def456
# Output: Verified: true/false

# Consistency proof
./verify -consistency -old-size 50 -new-size 100
```

## Demo Output

```
🔐 Step 1: Register workspace key (server)
  Registered: workspace-prod (ed25519)

📝 Step 2: Append envelopes (agent actions)
  Envelope 1: a1b2c3d4... (file_write)
  Envelope 2: d4e5f6a7... (git_commit)
  Envelope 3: b7c8d9e0... (shell_command)

🌳 Step 3: Build Merkle tree
  Root: f0e1d2c3b4a5...
  Leaves: 3

🔍 Step 4: Inclusion proof for envelope 2 (git_commit)
  Proof length: 2 siblings
  Verifying... ✅ VALID

🛡️  Step 5: Tamper detection
  ✅ Tampered envelope correctly REJECTED
```

## Origin

Extracted from **SEIF Protocol** (`seif-core` protocol + evidence log + transparency proofs).
Adapted for **Go 1.22+** with `crypto/ed25519` and canonical JSON.

## Related Vitrines

| Project | Description |
|---------|-------------|
| [authority-by-selection](https://github.com/and2carvalho/authority-by-selection) | Execution reconciliation blocks prompt injection |
| [governed-commit-agent](https://github.com/and2carvalho/governed-commit-agent) | Agent only commits byte-level delta you approved |
| [agent-room-demo](https://github.com/and2carvalho/agent-room-demo) | Multi-Agent Comm with loop protection |

## License

MIT — see [LICENSE](LICENSE)
