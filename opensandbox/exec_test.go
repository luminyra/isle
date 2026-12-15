package opensandbox

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luminyra/isle"
)

func TestCommandStream(t *testing.T) {
	for _, tc := range []struct {
		name      string
		lines     []string
		end, want string
		err       error
	}{
		{"lines", []string{"one", "two"}, "0", "one\ntwo", nil},
		{"empty", []string{"一", "", "二"}, "0", "一\n\n二", nil},
		{"newline", []string{"a\n", "b\r", "c"}, "0", "a\nb\rc", nil},
		{"nonzero", nil, "1", "", isle.ErrCommand},
		{"cut", []string{"partial"}, "", "", isle.ErrUnknown},
		{"limit", strings.Split(strings.Repeat(strings.Repeat("x", 4096)+"|", 256), "|"), "0", "", isle.ErrCommand},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				for _, line := range tc.lines {
					fmt.Fprintf(w, "data: {\"type\":\"stdout\",\"text\":%q}\n\n", line)
				}
				if tc.end != "" {
					fmt.Fprintf(w, "data: {\"type\":\"execution_complete\",\"exit_code\":%s}\n\n", tc.end)
				}
			}))
			defer srv.Close()
			p, err := New(srv.URL, "test")
			if err != nil {
				t.Fatal(err)
			}
			got, err := p.Exec(t.Context(), "one", "demo")
			if got != tc.want || err != tc.err {
				t.Fatalf("got %d bytes and %v, want %d bytes and %v", len(got), err, len(tc.want), tc.err)
			}
		})
	}
}
