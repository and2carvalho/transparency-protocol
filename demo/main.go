// Transparency Protocol Demo
// Run with: go run ./demo

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"github.com/and2carvalho/transparency-protocol/internal/merkle"
	"github.com/and2carvalho/transparency-protocol/internal/protocol"
	"github.com/and2carvalho/transparency-protocol/internal/storage"
)

func main() {
	fmt.Println("╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Transparency Protocol — Inclusion Verifier Demo             ║")
	fmt.Println("║  Sigstore-style transparency log with inclusion proofs       ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")

	store := storage.NewInMemoryStore()
	ctx := context.Background()

	// Register a workspace key (server-side)
	fmt.Println("\n🔐 Step 1: Register workspace key (server)")
	pubKey, privKey, _ := ed25519.GenerateKey(rand.Reader)
	key := &protocol.ServerKey{
		WorkspaceID:  "workspace-prod",
		PublicKey:    pubKey,
		RegisteredAt: time.Now(),
	}
	if err := store.RegisterKey(ctx, key); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("  Registered: %s (ed25519)\n", key.WorkspaceID)

	// Create envelopes (simulating agent actions)
	fmt.Println("\n📝 Step 2: Append envelopes (agent actions)")
	envelopes := []*protocol.Envelope{
		{
			Payload: map[string]any{
				"action": "file_write",
				"path":   "src/config.json",
				"hash":   "sha256:abc123...",
			},
			PrevID:    "",
			Timestamp: time.Now(),
			PublicKey: pubKey,
			Metadata: map[string]string{
				"agent": "codex",
				"repo":  "my-project",
			},
		},
		{
			Payload: map[string]any{
				"action": "git_commit",
				"hash":   "def456...",
				"message": "feat: add config",
			},
			PrevID:    "", // will be set
			Timestamp: time.Now(),
			PublicKey: pubKey,
			Metadata: map[string]string{
				"agent": "claude-code",
				"repo":  "my-project",
			},
		},
		{
			Payload: map[string]any{
				"action": "shell_command",
				"command": "npm test",
				"exit_code": 0,
			},
			PrevID:    "", // will be set
			Timestamp: time.Now(),
			PublicKey: pubKey,
			Metadata: map[string]string{
				"agent": "codex",
				"repo":  "my-project",
			},
		},
	}

	// Chain envelopes
	var prevID string
	for i, env := range envelopes {
		env.PrevID = prevID
		env.ID = env.ComputeID()

		// Sign the envelope ID
		sig := ed25519.Sign(privKey, []byte(env.ID))
		env.Signature = sig

		if err := store.AppendEnvelope(ctx, env); err != nil {
			log.Fatal(err)
		}

		prevID = env.ID
		fmt.Printf("  Envelope %d: %s... (%s)\n", i+1, env.ID[:16], env.Payload["action"])
	}

	// Build Merkle tree
	fmt.Println("\n🌳 Step 3: Build Merkle tree")
	leaves := make([][]byte, len(envelopes))
	for i, env := range envelopes {
		leaves[i] = []byte(env.ID)
	}
	tree := merkle.NewTree(leaves)
	fmt.Printf("  Root: %s\n", tree.RootHex())
	fmt.Printf("  Leaves: %d\n", len(leaves))

	// Update log state with root
	state, _ := store.GetLogState(ctx)
	state.RootHash = tree.RootHex()
	store.UpdateLogState(ctx, state)

	// Demonstrate inclusion proof
	fmt.Println("\n🔍 Step 4: Inclusion proof for envelope 2 (git_commit)")
	proof, err := tree.InclusionProof(1) // index 1 = second envelope
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("  Proof length: %d siblings\n", len(proof))
	fmt.Printf("  Verifying... ")

	verified := merkle.VerifyInclusion(leaves[1], 1, proof, tree.Root())
	if verified {
		fmt.Println("✅ VALID")
	} else {
		fmt.Println("❌ INVALID")
	}

	// Tamper detection
	fmt.Println("\n🛡️  Step 5: Tamper detection")
	tampered := make([]byte, len(leaves[1]))
	copy(tampered, leaves[1])
	tampered[0] ^= 0xFF // flip bits

	verified = merkle.VerifyInclusion(tampered, 1, proof, tree.Root())
	if !verified {
		fmt.Println("  ✅ Tampered envelope correctly REJECTED")
	} else {
		fmt.Println("  ❌ FAILED: tampered envelope accepted!")
	}

	// Parity story
	fmt.Println("\n📊 Parity Story: 327 envelopes diverged because:")
	fmt.Println("  1. HTML escaping in payload (Go vs TypeScript json.Marshal)")
	fmt.Println("  2. Random map ordering (Go 1.21 vs 1.22+ key sorting)")
	fmt.Println("  3. Timestamp precision (RFC3339 vs RFC3339Nano)")
	fmt.Println("\n  Fix: Canonical JSON with sorted keys + fixed timestamp format")

	fmt.Println("\n══════════════════════════════════════════════════════════════")
	fmt.Println("✅ Demo complete")
	fmt.Println("══════════════════════════════════════════════════════════════")
}