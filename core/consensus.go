// Package core provides core consensus interfaces and contracts.
// This package has zero dependencies on vm modules to avoid import cycles.
package core

import (
	"context"

	"lux.network/consensus/engine/interfaces"
	"lux.network/ids"
)

// BlockState represents block storage for consensus
type BlockState interface {
	// GetBlock gets a block
	GetBlock(ids.ID) (Block, error)

	// PutBlock puts a block
	PutBlock(Block) error

	// GetLastAccepted gets last accepted
	GetLastAccepted() (ids.ID, error)

	// SetLastAccepted sets last accepted
	SetLastAccepted(ids.ID) error
}

// Block represents a block
type Block interface {
	ID() ids.ID
	ParentID() ids.ID
	Height() uint64
	Timestamp() int64
	Bytes() []byte
	Verify(context.Context) error
	Accept(context.Context) error
	Reject(context.Context) error
}

// Tx represents a transaction
type Tx interface {
	ID() ids.ID
	Bytes() []byte
	Verify(context.Context) error
	Accept(context.Context) error
}

// UTXO represents an unspent transaction output
type UTXO interface {
	ID() ids.ID
	TxID() ids.ID
	OutputIndex() uint32
	Amount() uint64
}

// MessageType defines types of messages sent between VMs and consensus
type MessageType uint32

// Message types for VM communication.
// Values MUST match engine/chain/block.MessageType constants (iota + 1):
//   - block.PendingTxs    = 1
//   - block.StateSyncDone = 2
//
// The ForwardVMNotifications bridge casts block.MessageType to core.MessageType
// by value, so these must be numerically identical.
const (
	PendingTxs    MessageType = iota + 1 // = 1, matches block.PendingTxs
	StateSyncDone                        // = 2, matches block.StateSyncDone
)

// Message represents a message from VM to consensus engine
type Message struct {
	Type MessageType
	Data []byte
}

// Fx represents a feature extension interface
type Fx interface {
	Initialize(vm interface{}) error
	Bootstrapping() error
	Bootstrapped() error
}

// FxLifecycle represents the lifecycle methods for feature extensions
type FxLifecycle interface {
	Initialize(vm interface{}) error
	Bootstrapping() error
	Bootstrapped() error
	Shutdown() error
}

// VM re-exports engine/interfaces.VM
type VM = interfaces.VM

// AppError represents an application-level error
type AppError struct {
	Code    int
	Message string
}

func (e AppError) Error() string { return e.Message }

// State represents the operational state of a VM or consensus engine
type State = interfaces.State

// Re-export state constants from interfaces package
const (
	Unknown       = interfaces.Unknown
	Starting      = interfaces.Starting
	Syncing       = interfaces.Syncing
	Bootstrapping = interfaces.Bootstrapping
	Ready         = interfaces.Ready
	Degraded      = interfaces.Degraded
	Stopping      = interfaces.Stopping
	Stopped       = interfaces.Stopped
)
