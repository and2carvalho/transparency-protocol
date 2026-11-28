package merkle

import (
	"crypto/sha256"
	"encoding/hex"
)

// Tree implements a simple Merkle tree for transparency log
type Tree struct {
	leaves [][]byte
	root   []byte
}

// NewTree creates a new Merkle tree from leaf hashes
func NewTree(leaves [][]byte) *Tree {
	t := &Tree{leaves: leaves}
	t.root = t.computeRoot()
	return t
}

// Root returns the Merkle root hash
func (t *Tree) Root() []byte {
	return t.root
}

// RootHex returns the Merkle root as hex string
func (t *Tree) RootHex() string {
	return hex.EncodeToString(t.root)
}

// InclusionProof generates an inclusion proof for a leaf at index
func (t *Tree) InclusionProof(index int) ([][]byte, error) {
	if index < 0 || index >= len(t.leaves) {
		return nil, ErrIndexOutOfBounds
	}

	var proof [][]byte
	level := make([][]byte, len(t.leaves))
	copy(level, t.leaves)

	for len(level) > 1 {
		nextLevel := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i == index || i+1 == index {
				// This level contains our target - record sibling
				siblingIdx := i
				if i == index {
					siblingIdx = i + 1
				}
				if siblingIdx < len(level) {
					proof = append(proof, level[siblingIdx])
				}
			}

			if i+1 < len(level) {
				// Hash pair
				combined := append(level[i], level[i+1]...)
				hash := sha256.Sum256(combined)
				nextLevel = append(nextLevel, hash[:])
			} else {
				// Odd number - promote
				nextLevel = append(nextLevel, level[i])
			}
		}

		// Update index for next level
		index = index / 2
		level = nextLevel
	}

	return proof, nil
}

// VerifyInclusion verifies an inclusion proof
func VerifyInclusion(leaf []byte, index int, proof [][]byte, root []byte) bool {
	current := leaf
	idx := index

	for _, sibling := range proof {
		var combined []byte
		if idx%2 == 0 {
			// We are left child
			combined = append(current, sibling...)
		} else {
			// We are right child
			combined = append(sibling, current...)
		}
		hash := sha256.Sum256(combined)
		current = hash[:]
		idx = idx / 2
	}

	// Compare with root
	if len(current) != len(root) {
		return false
	}
	for i := range current {
		if current[i] != root[i] {
			return false
		}
	}
	return true
}

// ConsistencyProof generates a consistency proof between two tree sizes
func (t *Tree) ConsistencyProof(oldSize, newSize int) ([][]byte, error) {
	if oldSize > newSize || oldSize < 0 || newSize > len(t.leaves) {
		return nil, ErrInvalidSize
	}

	// Simplified: return intermediate hashes
	// Production would implement RFC 6962 consistency proof
	var proof [][]byte
	for i := oldSize; i < newSize; i++ {
		proof = append(proof, t.leaves[i])
	}
	return proof, nil
}

// computeRoot computes the Merkle root from leaves
func (t *Tree) computeRoot() []byte {
	if len(t.leaves) == 0 {
		emptyHash := sha256.Sum256([]byte("empty"))
		return emptyHash[:]
	}

	level := make([][]byte, len(t.leaves))
	copy(level, t.leaves)

	for len(level) > 1 {
		nextLevel := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				combined := append(level[i], level[i+1]...)
				hash := sha256.Sum256(combined)
				nextLevel = append(nextLevel, hash[:])
			} else {
				nextLevel = append(nextLevel, level[i])
			}
		}
		level = nextLevel
	}

	return level[0]
}

// AddLeaf adds a new leaf and updates root
func (t *Tree) AddLeaf(leaf []byte) {
	t.leaves = append(t.leaves, leaf)
	t.root = t.computeRoot()
}