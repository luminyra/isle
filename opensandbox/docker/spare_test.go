package docker

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/isle"
)

func TestWarm(t *testing.T) {
	d, p := start(t)
	ctx := t.Context()
	s := order()
	warm := func(count, want int) {
		t.Helper()
		if err := p.Warm(ctx, []isle.Spare{{Spec: s, Count: count}}); err != nil || len(d.boxes) != want {
			t.Fatalf("%v, %d containers; want %d", err, len(d.boxes), want)
		}
	}
	warm(2, 4)
	warm(2, 4)
	made := func() (n int) {
		for _, c := range d.calls {
			if c == "POST /containers/create" {
				n++
			}
		}
		return n
	}
	before := made()
	x, err := p.Create(ctx, s)
	if err != nil || made() != before || x.ID != p.id("r") {
		t.Fatalf("%+v, %v: %d created", x, err, made()-before)
	}
	side, main := d.boxes[sidecar(x.ID)], d.boxes[box(x.ID)]
	if side == nil || main == nil || string(main.files[envFile]) != "A='b'\n" || !strings.HasPrefix(string(side.files[requestFile]), "r ") {
		t.Fatal(d.calls)
	}
	if got, err := p.FindByRequest(ctx, "r"); err != nil || got != x || got.State != isle.StateRunning {
		t.Errorf("%+v, %v", got, err)
	}
	// Neither Warm nor Reap touches what was handed out.
	expiry := string(side.files[expiresFile])
	warm(0, 2)
	if err := p.Reap(ctx); err != nil || len(d.boxes) != 2 || string(side.files[expiresFile]) != expiry {
		t.Error(err, len(d.boxes))
	}
	// The same request again does not get another.
	warm(1, 4)
	if _, err := p.Create(ctx, s); !errors.Is(err, isle.ErrUnknown) || d.boxes[box(x.ID)] != main {
		t.Error(err)
	}

	// What differs gets one of its own.
	warm(1, 4)
	for name, change := range map[string]func(*isle.Spec){
		"an image":       func(s *isle.Spec) { s.Image = "other" },
		"memory":         func(s *isle.Spec) { s.MemoryMiB++ },
		"a network":      func(s *isle.Spec) { s.Egress = &isle.Egress{Allow: []string{"example.com"}} },
		"a quoted value": func(s *isle.Spec) { s.Env = map[string]string{"A": `'"`} },
	} {
		o := order()
		o.Request = "other-" + strings.ReplaceAll(name, " ", "-")
		change(&o)
		before := made()
		y, err := p.Create(ctx, o)
		if err != nil || made() != before+2 {
			t.Errorf("%s: %v, %d created", name, err, made()-before)
		}
		_ = p.Delete(ctx, y.ID)
	}

	// A spare that died is not handed out, and Create makes one instead.
	d.change(func() {
		for name, b := range d.boxes {
			if strings.HasPrefix(name, "isle-net-spare-") {
				b.status = "exited"
			}
		}
	})
	o := order()
	o.Request = "after"
	if y, err := p.Create(ctx, o); err != nil || y.ID != p.id("after") || len(d.boxes) != 4 {
		t.Errorf("%+v, %v, %d containers", y, err, len(d.boxes))
	}
}

// A spare lives while Warm is called, and only then.
func TestSpareExpires(t *testing.T) {
	d, p := start(t)
	list := []isle.Spare{{Spec: order(), Count: 1}}
	if err := p.Warm(t.Context(), list); err != nil {
		t.Fatal(err)
	}
	for k := range p.spare.ready {
		p.spare.ready[k][0].expires = time.Now().Add(spareLife / 2)
		if err := p.Warm(t.Context(), list); err != nil || time.Until(p.spare.ready[k][0].expires) < spareLife*3/4 || len(d.boxes) != 2 {
			t.Error("not renewed: ", err, len(d.boxes))
		}
		p.spare.ready[k][0].expires = time.Now().Add(spareLeft / 2)
	}
	if _, ok := p.pop(kind(order())); ok {
		t.Error("handed out just before it expired")
	}
}

// The spares of a process that was killed go with the first Warm of the next,
// and what it had handed out stays.
func TestStrays(t *testing.T) {
	d, p := start(t)
	list := []isle.Spare{{Spec: order(), Count: 2}}
	if err := p.Warm(t.Context(), list); err != nil {
		t.Fatal(err)
	}
	x, err := p.Create(t.Context(), order())
	if err != nil {
		t.Fatal(err)
	}
	next, err := New(p.c)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := next.Warm(t.Context(), list[:1]); err != nil || len(d.boxes) != 6 || d.boxes[box(x.ID)] == nil {
			t.Fatalf("%v, %d containers", err, len(d.boxes))
		}
	}
	for _, s := range p.spare.ready[kind(order())] {
		if d.boxes[box(s.id)] != nil {
			t.Error("a stray is left")
		}
	}
}

// Between the two renames a sandbox is on its way, and not a failed one.
func TestHalfHandedOut(t *testing.T) {
	d, p := start(t)
	if err := p.Warm(t.Context(), []isle.Spare{{Spec: order(), Count: 1}}); err != nil {
		t.Fatal(err)
	}
	id := p.id("r")
	d.change(func() {
		for name, b := range d.boxes {
			b.created = time.Now().Add(-time.Hour)
			if strings.HasPrefix(name, "isle-net-") {
				b.files[requestFile] = handed("r", time.Now())
				delete(d.boxes, name)
				d.boxes[sidecar(id)] = b
			}
		}
	})
	if x, err := p.Get(t.Context(), id); err != nil || x.State != isle.StatePending || x.Request != "r" {
		t.Errorf("%+v, %v", x, err)
	}
	if err := p.Reap(t.Context()); err != nil || len(d.boxes) != 2 {
		t.Errorf("reaped at once: %v, %d", err, len(d.boxes))
	}
	d.change(func() { d.boxes[sidecar(id)].files[requestFile] = handed("r", time.Now().Add(-time.Hour)) })
	if x, err := p.Get(t.Context(), id); err != nil || x.State != isle.StateFailed {
		t.Errorf("%+v, %v", x, err)
	}
}

func TestQuote(t *testing.T) {
	for v, want := range map[string]string{"a b": "A='a b'\n", "": "A=''\n", "$X\n\\": "A='$X\n\\'\n", "it's": "A=\"it's\"\n"} {
		if got, ok := quote(map[string]string{"A": v}); !ok || string(got) != want {
			t.Errorf("%q: %q, %v", v, got, ok)
		}
	}
	for _, v := range []string{`'"`, "'$X", `'\`} {
		if got, ok := quote(map[string]string{"A": v}); ok {
			t.Errorf("%q: %q", v, got)
		}
	}
	if !slices.Equal([]string{kind(order())}, []string{kind(func() isle.Spec { s := order(); s.Request, s.Env, s.Expires = "x", nil, time.Time{}; return s }())}) {
		t.Error("a request, an environment or an expiry makes another kind")
	}
}
