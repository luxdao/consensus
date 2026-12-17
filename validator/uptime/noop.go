// Package uptime re-exports github.com/luxfi/validators/uptime.
package uptime

import (
	"lux.network/validators/uptime"
)

// Calculator is an alias for uptime.Calculator
type Calculator = uptime.Calculator

// NoOpCalculator is an alias for uptime.NoOpCalculator
type NoOpCalculator = uptime.NoOpCalculator

// ZeroUptimeCalculator is an alias for uptime.ZeroUptimeCalculator
type ZeroUptimeCalculator = uptime.ZeroUptimeCalculator
