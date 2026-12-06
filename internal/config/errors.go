package config

import (
	"fmt"
	"strings"
)

// ValidationError describes a single configuration validation failure.
type ValidationError struct {
	Field  string
	Reason string
}

func (e ValidationError) Error() string {
	if e.Field == "" {
		return e.Reason
	}
	return fmt.Sprintf("%s: %s", e.Field, e.Reason)
}

// ValidationErrors aggregates one or more configuration validation errors.
type ValidationErrors []ValidationError

func (e ValidationErrors) Error() string {
	if len(e) == 0 {
		return ""
	}
	if len(e) == 1 {
		return e[0].Error()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "configuration invalid (%d errors):", len(e))
	for _, item := range e {
		fmt.Fprintf(&b, "\n  - %s", item.Error())
	}
	return b.String()
}
