package compatibility

import (
	"fmt"

	"modernc.org/sqlite"
)

// RegisterConfig is the configuration for the register function.
type RegisterConfig struct {
	Functions []Function
}

// Option is a function that configures the register function.
type Option func(*RegisterConfig)

// Function is a function that can be registered with the database.
type Function struct {
	Name           string
	Implementation sqlite.FunctionImpl
}

// FunctionType is the type of function that can be registered with the database.
type FunctionType string

const (
	FunctionTypeScalar FunctionType = "scalar" // FunctionTypeScalar is a scalar function.
)

// Register all of the compatibility functions.
//
// In order to register a function, you must pass in one or more options.
func Register(options ...Option) error {
	config := &RegisterConfig{}
	for _, option := range options {
		option(config)
	}

	for _, function := range config.Functions {
		err := sqlite.RegisterFunction(function.Name, &function.Implementation)
		if err != nil {
			return fmt.Errorf("compatibility: could not register function %q: %w", function.Name, err)
		}
	}

	return nil
}
