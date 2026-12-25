package opensandbox

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/luminyra/isle"
)

func TestPort(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, want string
		status, port         int
		err                  error
	}{
		{"a port", "127.0.0.1:40001/proxy/44772", "http://127.0.0.1:40001/proxy/3000", 200, 3000, nil},
		{"port 8080", "127.0.0.1:40001/proxy/44772", "http://127.0.0.1:40001/proxy/8080", 200, 8080, nil},
		{"by name", "localhost:40001/proxy/44772", "http://localhost:40001/proxy/3000", 200, 3000, nil},
		{"on a network", "10.0.0.5:40001/proxy/44772", "", 200, 3000, isle.ErrUnsupported},
		{"on every address", "0.0.0.0:40001/proxy/44772", "", 200, 3000, isle.ErrUnsupported},
		{"a name that looks local", "127.0.0.1.example.com:40001/proxy/44772", "", 200, 3000, isle.ErrUnsupported},
		{"user information", "127.0.0.1:1@example.com:40001/proxy/44772", "", 200, 3000, isle.ErrUnsupported},
		{"straight to the container", "172.17.0.2:44772", "", 200, 3000, isle.ErrUnsupported},
		{"no sandbox", "", "", 404, 3000, isle.ErrMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := serve(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/sandboxes/one/endpoints/44772" {
					t.Error(r.URL)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"endpoint":%q}`, tc.endpoint)
			})
			u, err := p.Port(t.Context(), "one", tc.port)
			if !errors.Is(err, tc.err) || err == nil && u.URL.String() != tc.want {
				t.Errorf("%v, %v", u, err)
			}
		})
	}
	// The server is not even asked for the ports of OpenSandbox's own.
	p := serve(t, func(http.ResponseWriter, *http.Request) { t.Error("asked") })
	for _, port := range []int{-1, 0, 65536, 44772, 18080, 18081} {
		if _, err := p.Port(t.Context(), "one", port); !errors.Is(err, isle.ErrInvalid) {
			t.Errorf("port %d: %v", port, err)
		}
	}
	if _, err := p.Port(t.Context(), "../x", 80); !errors.Is(err, isle.ErrInvalid) {
		t.Error(err)
	}
}
