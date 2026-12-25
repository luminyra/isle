package opensandbox

import (
	"os"
	"strings"
	"testing"

	"github.com/luminyra/isle/opensandbox/internal/conform"
)

// TestLocal runs against the server that local.sh starts.
func TestLocal(t *testing.T) {
	origin := os.Getenv("ISLE_ORIGIN")
	if origin == "" {
		t.Skip("run sh local.sh go test -v -run TestLocal")
	}
	p, err := New(origin, os.Getenv("OPENSANDBOX_SERVER_API_KEY"), "isle-test")
	if err != nil {
		t.Fatal(err)
	}
	conform.Suite{
		P: p, Open: true, Host: origin[strings.LastIndex(origin, ":")+1:] + "/health",
		Container: func(id string) string { return "sandbox-" + id },
	}.Run(t)
}
