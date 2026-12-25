package docker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/luminyra/isle"
	"github.com/luminyra/isle/opensandbox/internal/agent"
)

// A spare is a sandbox that runs and has no request. It is handed out by
// giving its sidecar the name that follows from a request, which only one
// container can have: a request gets one sandbox, spare or not.
//
// The spares are known to the process that made them alone. If it dies, they
// expire.
type spare struct {
	id      string // names its containers until it is taken
	expires time.Time
}

type spares struct {
	sync.Mutex
	// ready are those to hand out, by what they are.
	ready map[string][]spare
	// lost is when Reap first saw a sandbox without an expiry.
	lost map[string]time.Time
	// once has the first Warm delete the spares of an earlier process.
	once sync.Once
	// warming is held by the one Warm that runs.
	warming sync.Mutex
}

const (
	// envFile holds the environment of a sandbox that was a spare. The agent
	// reads it for each command.
	envFile = "/etc/isle-env"
	// requestFile holds, in the sidecar, the request that took a spare, and
	// when, in Unix seconds.
	requestFile = "/etc/isle-request"
	// spareLife is how long a spare stays without a Warm, and spareLeft how
	// much of it one must have left to be handed out.
	spareLife, spareLeft = 2 * time.Minute, 20 * time.Second
	// filling is how many spares are made at once: more would slow down the
	// sandboxes that somebody waits for.
	filling = 2
	// handing is how long it may take to hand one out.
	handing = 10 * time.Second
)

func handed(request string, at time.Time) []byte {
	return fmt.Appendf(nil, "%s %d", request, at.Unix())
}

// kind names what a spare must have in common with a Spec. It is a hash, as
// credentials are in it, and never leaves the process.
func kind(s isle.Spec) string {
	s.Request, s.Env, s.Expires, s.Require = "", nil, time.Time{}, isle.Capabilities{}
	if s.Egress == nil {
		s.Egress = &isle.Egress{Public: true}
	}
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// pop returns a spare that nobody else gets.
func (p *Provider) pop(kind string) (spare, bool) {
	p.spare.Lock()
	defer p.spare.Unlock()
	for list := p.spare.ready[kind]; len(list) > 0; {
		x := list[0]
		list = list[1:]
		p.spare.ready[kind] = list
		if time.Until(x.expires) > spareLeft {
			return x, true
		}
	}
	return spare{}, false
}

// quote writes an environment as the agent reads it. It cannot write every
// value: ok is false for one with both a quote and what is expanded or
// escaped in the other quotes.
func quote(env map[string]string) (file []byte, ok bool) {
	var b strings.Builder
	for k, v := range env {
		q := "'"
		if strings.Contains(v, q) {
			if q = `"`; strings.ContainsAny(v, "\"$\\") {
				return nil, false
			}
		}
		b.WriteString(k + "=" + q + v + q + "\n")
	}
	return []byte(b.String()), true
}

// take hands a spare to a request, and reports whether there was one. An error
// means that the request has a sandbox, or may have one.
func (p *Provider) take(ctx context.Context, id string, s isle.Spec) (bool, error) {
	env, ok := quote(s.Env)
	if !ok {
		return false, nil
	}
	for {
		x, ok := p.pop(kind(s))
		if !ok {
			return false, nil
		}
		done, err := p.hand(ctx, x, id, s, env)
		if done || err != nil {
			return done, err
		}
	}
}

// hand gives x the names of id. Without an error, false means that x was not
// fit, and is gone.
func (p *Provider) hand(ctx context.Context, x spare, id string, s isle.Spec, env []byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	}
	// To its end even if ctx ends, or a sandbox would be left halfway.
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), handing)
	defer stop()
	n, netErr := p.own(ctx, sidecar(x.id))
	b, err := p.own(ctx, box(x.id))
	if err = errors.Join(netErr, err); err != nil || n.State.Status != "running" || b.State.Status != "running" {
		p.drop(x.id)
		return false, nil
	}
	// By their IDs from here on: names change, and those of id may be
	// another's.
	give := func() error {
		if err := p.d.write(ctx, n.ID, map[string][]byte{expiresFile: expiry(s.Expires), requestFile: handed(s.Request, time.Now())}); err != nil {
			return err
		}
		if len(env) > 0 {
			if err := p.d.write(ctx, b.ID, map[string][]byte{envFile: env}); err != nil {
				return err
			}
		}
		if err := p.d.rename(ctx, n.ID, sidecar(id)); err != nil {
			return err
		}
		return p.d.rename(ctx, b.ID, box(id))
	}
	if err = give(); err == nil {
		return true, nil
	}
	for _, c := range []string{b.ID, n.ID} {
		if e := p.d.remove(ctx, c); e != nil && !errors.Is(e, isle.ErrMissing) {
			err = errors.Join(err, e)
		}
	}
	return false, fmt.Errorf("%w: hand out a spare: %w", isle.ErrUnknown, errors.New(err.Error()))
}

// drop deletes a spare.
func (p *Provider) drop(id string) {
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	// What fails goes when it expires.
	_ = p.Delete(ctx, id)
}

// Warm implements isle.Warmer.
func (p *Provider) Warm(ctx context.Context, list []isle.Spare) error {
	if !p.spare.warming.TryLock() {
		return nil
	}
	defer p.spare.warming.Unlock()
	want, specs := map[string]int{}, map[string]isle.Spec{}
	able, _ := p.Capabilities(ctx)
	for _, l := range list {
		s := l.Spec
		s.Request, s.Env, s.Expires = "spare", nil, time.Now().Add(spareLife)
		if err := s.Validate(able); err != nil {
			return err
		}
		s.Request = ""
		k := kind(s)
		want[k], specs[k] = want[k]+max(l.Count, 0), s
	}

	p.spare.once.Do(func() { p.strays(ctx) })
	// What is too many goes, and so does what is dead. One that is renewed is
	// not handed out meanwhile: its new expiry could replace that of whoever
	// got it.
	p.spare.Lock()
	var surplus []spare
	type due struct {
		spare
		kind string
	}
	var renew []due
	for k, have := range p.spare.ready {
		n := min(len(have), want[k])
		surplus = append(surplus, have[n:]...)
		var stay []spare
		for _, x := range have[:n] {
			if time.Until(x.expires) > spareLife*3/4 {
				stay = append(stay, x)
			} else {
				renew = append(renew, due{x, k})
			}
		}
		if p.spare.ready[k] = stay; len(stay) == 0 {
			delete(p.spare.ready, k)
		}
	}
	p.spare.Unlock()
	var wait sync.WaitGroup
	for _, x := range surplus {
		wait.Go(func() { p.drop(x.id) })
	}
	for _, x := range renew {
		until := time.Now().Add(spareLife)
		if p.Extend(ctx, x.id, until) != nil || !p.alive(ctx, x.id) {
			wait.Go(func() { p.drop(x.id) })
			continue
		}
		p.put(x.kind, spare{x.id, until})
	}
	wait.Wait()

	var mu sync.Mutex
	var failed []error
	slots := make(chan struct{}, filling)
	for k, n := range want {
		p.spare.Lock()
		n -= len(p.spare.ready[k])
		p.spare.Unlock()
		for range n {
			slots <- struct{}{}
			wait.Go(func() {
				defer func() { <-slots }()
				if err := p.add(ctx, k, specs[k]); err != nil {
					mu.Lock()
					failed = append(failed, err)
					mu.Unlock()
				}
			})
		}
	}
	wait.Wait()
	return errors.Join(failed...)
}

// strays deletes the spares that a process of the same owner left when it was
// killed: nobody hands them out any more. One that shares the owner with
// another process that runs, which it should not, takes away its spares, and
// that one makes others.
func (p *Provider) strays(ctx context.Context) {
	list, err := p.list(ctx)
	if err != nil {
		return // they expire
	}
	var wait sync.WaitGroup
	for id := range list {
		if strings.HasPrefix(id, "spare-") {
			wait.Go(func() { p.drop(id) })
		}
	}
	wait.Wait()
}

// put adds a spare to those to hand out.
func (p *Provider) put(kind string, x spare) {
	p.spare.Lock()
	defer p.spare.Unlock()
	if p.spare.ready == nil {
		p.spare.ready = map[string][]spare{}
	}
	p.spare.ready[kind] = append(p.spare.ready[kind], x)
}

func (p *Provider) alive(ctx context.Context, id string) bool {
	x, err := p.Get(ctx, id)
	return err == nil && x.State == isle.StateRunning
}

// add makes a spare and has it ready once its agent answers.
func (p *Provider) add(ctx context.Context, kind string, s isle.Spec) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, image := range []string{p.c.SidecarImage, p.c.AgentImage, s.Image} {
		if err := p.d.pull(ctx, image); err != nil {
			return err
		}
	}
	x := spare{"spare-" + strings.ToLower(rand.Text()), time.Now().Add(spareLife)}
	s.Expires = x.expires
	ctx, stop := context.WithTimeout(ctx, creation)
	defer stop()
	err := p.create(ctx, x.id, s)
	for err == nil {
		if _, err = p.List(ctx, x.id, "/"); err == nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
			err = nil
		}
	}
	if err != nil {
		p.drop(x.id)
		return agent.Classify(err)
	}
	p.put(kind, x)
	return nil
}
