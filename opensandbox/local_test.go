package opensandbox

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/luminyra/isle"
)

func TestLocal(t *testing.T) {
	if os.Getenv("ISLE_ORIGIN") == "" {
		t.Skip("run sh local.sh go test -v -run TestLocal")
	}
	p, err := New(os.Getenv("ISLE_ORIGIN"), os.Getenv("OPENSANDBOX_SERVER_API_KEY"), "isle-test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	key := uuid.NewV7().String()
	x, err := p.Create(ctx, isle.Spec{Request: key, Template: "test", Image: "alpine:3.23", CPU: 1, MemoryMiB: 256, Expires: time.Now().Add(90 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := p.Delete(context.Background(), x.ID); err != nil && err != isle.ErrMissing {
			t.Error(err)
		}
	}()
	for ctx.Err() == nil {
		found, err := p.FindByRequest(ctx, key)
		if err == nil && found.ID == x.ID && found.State == "running" {
			break
		}
		if found.State == "failed" {
			t.Fatal(found)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	lines, err := p.Exec(ctx, x.ID, "echo one && echo two")
	if err != nil || lines != "one\ntwo" {
		t.Fatalf("stdout %q, %v", lines, err)
	}
	out, err := p.Exec(ctx, x.ID, "mkdir -p /tmp/work && echo isle >/tmp/work/test && cat /tmp/work/test")
	if err != nil || strings.TrimSpace(out) != "isle" {
		t.Fatal(out, err)
	}
}
