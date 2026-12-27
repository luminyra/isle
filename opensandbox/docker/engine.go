package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/luminyra/isle"
)

// api is the version of the Docker Engine's API that is used: 1.48, of Docker
// 28, is the first that mounts an image.
const api = "/v1.48"

// engine asks the Docker Engine through its socket.
type engine struct{ http *http.Client }

func newEngine(socket string) engine {
	return engine{&http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", socket)
			},
			MaxIdleConnsPerHost: 16, IdleConnTimeout: time.Minute,
		}}}
}

// refusal is an answer of the Docker Engine other than 2xx and 304.
type refusal struct {
	status  int
	message string
}

func (r *refusal) Error() string {
	return "docker: " + r.message + " (" + strconv.Itoa(r.status) + ")"
}

func (r *refusal) Unwrap() error {
	switch {
	case r.status == http.StatusNotFound:
		return isle.ErrMissing
	case strings.Contains(r.message, "storage-opt"):
		return fmt.Errorf("%w: Docker cannot limit the disk here", isle.ErrUnsupported)
	case r.status == http.StatusBadRequest:
		return isle.ErrInvalid
	}
	return isle.ErrUnknown
}

func conflict(err error) bool {
	r, ok := errors.AsType[*refusal](err)
	return ok && r.status == http.StatusConflict
}

const maxAnswer = 32 << 20

func (e engine) send(ctx context.Context, method, path string, q url.Values, kind string, body io.Reader) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, method, "http://docker"+api+path+"?"+q.Encode(), body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", isle.ErrInvalid, err)
	}
	if body != nil {
		r.Header.Set("Content-Type", kind)
	}
	res, err := e.http.Do(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	}
	if res.StatusCode/100 == 2 || res.StatusCode == http.StatusNotModified {
		return res, nil
	}
	defer res.Body.Close()
	var m struct{ Message string }
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	if json.Unmarshal(b, &m) != nil {
		m.Message = string(b)
	}
	return nil, &refusal{res.StatusCode, m.Message}
}

// call sends in as JSON and reads the answer into out, unless they are nil.
func (e engine) call(ctx context.Context, method, path string, q url.Values, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("%w: %w", isle.ErrInvalid, err)
		}
		body = bytes.NewReader(b)
	}
	res, err := e.send(ctx, method, path, q, "application/json", body)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxAnswer))
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxAnswer)).Decode(out); err != nil {
		return fmt.Errorf("%w: docker: %w", isle.ErrUnknown, err)
	}
	return nil
}

// pull fetches an image unless the machine has it.
func (e engine) pull(ctx context.Context, image string) error {
	err := e.call(ctx, http.MethodGet, "/images/"+image+"/json", nil, nil, nil)
	if !errors.Is(err, isle.ErrMissing) {
		return err
	}
	q := url.Values{"fromImage": {image}}
	if at := image[strings.LastIndex(image, "/")+1:]; !strings.ContainsAny(at, ":@") {
		// Without a tag Docker fetches them all.
		q.Set("tag", "latest")
	}
	res, err := e.send(ctx, http.MethodPost, "/images/create", q, "", nil)
	if errors.Is(err, isle.ErrMissing) {
		return fmt.Errorf("%w: %w", isle.ErrInvalid, errors.New(err.Error()))
	}
	if err != nil {
		return err
	}
	defer res.Body.Close()
	// The answer is the progress, and an error is a line of it.
	for dec := json.NewDecoder(res.Body); ; {
		var line struct{ Error string }
		if err := dec.Decode(&line); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("%w: pull %s: %w", isle.ErrUnknown, image, err)
		}
		if line.Error != "" {
			return fmt.Errorf("%w: pull %s: %s", isle.ErrUnknown, image, line.Error)
		}
	}
}

// rename gives a container a name that no other has, or is a conflict.
func (e engine) rename(ctx context.Context, name, to string) error {
	return e.call(ctx, http.MethodPost, "/containers/"+name+"/rename", url.Values{"name": {to}}, nil, nil)
}

// container is what Docker says of one.
type container struct {
	ID         string `json:"Id"`
	Created    time.Time
	State      struct{ Status string }
	HostConfig struct{ NanoCPUs int64 }
	Config     struct{ Labels map[string]string }
	Network    struct {
		Ports map[string][]struct{ HostIP, HostPort string }
	} `json:"NetworkSettings"`
}

func (e engine) inspect(ctx context.Context, name string) (c container, err error) {
	err = e.call(ctx, http.MethodGet, "/containers/"+name+"/json", nil, nil, &c)
	return c, err
}

// port returns where a port of the container is published.
func (c container) port(n int) (string, error) {
	for _, b := range c.Network.Ports[strconv.Itoa(n)+"/tcp"] {
		if ip := net.ParseIP(b.HostIP); ip != nil && ip.IsLoopback() && b.HostPort != "" {
			return net.JoinHostPort(b.HostIP, b.HostPort), nil
		}
	}
	return "", fmt.Errorf("%w: the sandbox publishes no port", isle.ErrUnknown)
}

// remove deletes a container with its anonymous volumes.
func (e engine) remove(ctx context.Context, name string) error {
	err := e.call(ctx, http.MethodDelete, "/containers/"+name, url.Values{"force": {"1"}, "v": {"1"}}, nil, nil)
	if conflict(err) {
		// Somebody else is at it.
		return fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	}
	return err
}

// write puts small files, by their paths, into a container, whether or not it
// runs.
func (e engine) write(ctx context.Context, name string, files map[string][]byte) error {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for path, content := range files {
		_ = w.WriteHeader(&tar.Header{Name: strings.TrimPrefix(path, "/"), Mode: 0o644, Size: int64(len(content)), ModTime: time.Now()})
		_, _ = w.Write(content)
	}
	if err := w.Close(); err != nil {
		return err
	}
	res, err := e.send(ctx, http.MethodPut, "/containers/"+name+"/archive", url.Values{"path": {"/"}}, "application/x-tar", &b)
	if err == nil {
		res.Body.Close()
	}
	return err
}

// read returns a small file of a container.
func (e engine) read(ctx context.Context, name, path string) ([]byte, error) {
	res, err := e.send(ctx, http.MethodGet, "/containers/"+name+"/archive", url.Values{"path": {path}}, "", nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	r := tar.NewReader(res.Body)
	if _, err := r.Next(); err != nil {
		return nil, fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	}
	b, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	}
	return b, nil
}
