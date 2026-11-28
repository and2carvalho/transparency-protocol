package merkle

import "errors"

var (
	ErrIndexOutOfBounds = errors.New("merkle: index out of bounds")
	ErrInvalidSize      = errors.New("merkle: invalid size for consistency proof")
	ErrEmptyTree        = errors.New("merkle: tree is empty")
)