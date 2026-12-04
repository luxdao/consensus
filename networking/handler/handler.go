package handler

import (
	"context"

	"lux.network/consensus/core/router"
	"lux.network/ids"
)

// Handler handles network messages
type Handler interface {
	// HandleInbound handles inbound messages
	HandleInbound(context.Context, Message) error

	// HandleOutbound handles outbound messages
	HandleOutbound(context.Context, Message) error

	// Connected handles node connection
	Connected(context.Context, ids.NodeID) error

	// Disconnected handles node disconnection
	Disconnected(context.Context, ids.NodeID) error
}

// Message represents a network message
type Message struct {
	NodeID    ids.NodeID
	RequestID uint32
	Op        Op
	Message   []byte
}

// Op re-exports from core/router for consistency
type Op = router.Op

// Op constants re-exported from core/router
const (
	GetAcceptedFrontier = router.GetAcceptedFrontier
	AcceptedFrontier    = router.AcceptedFrontier
	GetAccepted         = router.GetAccepted
	Accepted            = router.Accepted
	Get                 = router.Get
	Put                 = router.Put
	PushQuery           = router.PushQuery
	PullQuery           = router.PullQuery
	Vote                = router.Vote
	GetContext          = router.GetContext
	Context             = router.Context
	Gossip              = router.Gossip

	// State-sync ops (frontier round + EVM App transport) — see core/router.
	GetStateSummaryFrontier = router.GetStateSummaryFrontier
	StateSummaryFrontier    = router.StateSummaryFrontier
	GetAcceptedStateSummary = router.GetAcceptedStateSummary
	AcceptedStateSummary    = router.AcceptedStateSummary
	AppRequest              = router.AppRequest
	AppResponse             = router.AppResponse
	AppError                = router.AppError
)
