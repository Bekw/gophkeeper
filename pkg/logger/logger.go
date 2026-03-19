// Package logger provides a thin wrapper around go.uber.org/zap
// so that all components in GophKeeper use a consistently configured logger.
package logger

import "go.uber.org/zap"

// New creates a production zap.Logger.
// If debug is true, a development logger with human-readable output is returned instead.
func New(debug bool) (*zap.Logger, error) {
	if debug {
		return zap.NewDevelopment()
	}
	return zap.NewProduction()
}

// Must is a convenience wrapper that panics when New returns an error.
// Intended for use in main() where logger initialisation failure is fatal.
func Must(debug bool) *zap.Logger {
	l, err := New(debug)
	if err != nil {
		panic("logger: " + err.Error())
	}
	return l
}
