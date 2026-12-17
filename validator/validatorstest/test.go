// Package validatorstest re-exports github.com/luxfi/validators/validatorstest.
package validatorstest

import (
	"lux.network/validators/validatorstest"
)

// State is an alias for validatorstest.State
type State = validatorstest.State

// TestState is an alias for validatorstest.TestState
type TestState = validatorstest.TestState

// NewTestState re-exports validatorstest.NewTestState
func NewTestState() *TestState {
	return validatorstest.NewTestState()
}
