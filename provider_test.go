package isle

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCommandError(t *testing.T) {
	var err error = &CommandError{Exit: 2, Stderr: "boom"}
	if !errors.Is(err, ErrCommand) || !strings.Contains(err.Error(), "exit code 2") {
		t.Errorf("err = %v", err)
	}
	if ce, ok := errors.AsType[*CommandError](fmt.Errorf("wrapped: %w", err)); !ok || ce.Stderr != "boom" {
		t.Error("AsType")
	}
}
