// Package version re-exports lux.network/version.
package version

import (
	"lux.network/version"
)

// Application re-exports version.Application.
type Application = version.Application

// Current returns the current application version
func Current() *Application {
	return version.CurrentApp
}
