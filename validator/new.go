// Package validators re-exports lux.network/validators.
package validators

import (
	"lux.network/validators"
)

// NewManager creates a new validator manager
func NewManager() Manager {
	return validators.NewManager()
}
