package docker

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/luminyra/isle"
)

var containerID = regexp.MustCompile("^[0-9a-f]{64}$")

// Stats samples the running work container by immutable Docker ID. No labels,
// environment variables or Docker error bodies are returned to the caller.
func (p *Provider) Stats(ctx context.Context, id string) (isle.Stats, error) {
	if !isle.ValidID(id) {
		return isle.Stats{}, isle.ErrInvalid
	}
	c, err := p.own(ctx, box(id))
	if err != nil {
		return isle.Stats{}, statsError(ctx, err)
	}
	if c.State.Status != "running" || c.Config.Labels[roleLabel] != "sandbox" {
		return isle.Stats{}, isle.ErrMissing
	}
	if !containerID.MatchString(c.ID) {
		return isle.Stats{}, isle.ErrUnknown
	}
	var sample dockerStats
	if err := p.d.call(ctx, http.MethodGet, "/containers/"+c.ID+"/stats", url.Values{"stream": {"false"}}, nil, &sample); err != nil {
		return isle.Stats{}, statsError(ctx, err)
	}
	if sample.ID != c.ID || sample.Read.IsZero() || sample.Memory.Limit <= 0 {
		return isle.Stats{}, isle.ErrUnknown
	}
	return sample.metrics(c.HostConfig.NanoCPUs), nil
}

func statsError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, isle.ErrMissing) {
		return isle.ErrMissing
	}
	return isle.ErrUnknown
}

type cpuStats struct {
	Usage struct {
		Total  uint64   `json:"total_usage"`
		PerCPU []uint64 `json:"percpu_usage"`
	} `json:"cpu_usage"`
	System uint64 `json:"system_cpu_usage"`
	Online int    `json:"online_cpus"`
}

type dockerStats struct {
	ID       string
	Read     time.Time
	CPU      cpuStats `json:"cpu_stats"`
	Previous cpuStats `json:"precpu_stats"`
	Memory   struct {
		Usage, Limit int64
		Stats        struct {
			TotalInactive *int64 `json:"total_inactive_file"`
			Inactive      int64  `json:"inactive_file"`
		}
	} `json:"memory_stats"`
	PIDs  struct{ Current int64 } `json:"pids_stats"`
	Block struct {
		Bytes []struct {
			Op    string
			Value int64
		} `json:"io_service_bytes_recursive"`
	} `json:"blkio_stats"`
}

func (s dockerStats) metrics(nanoCPUs int64) isle.Stats {
	out := isle.Stats{At: s.Read.UTC(), CPULimit: float64(nanoCPUs) / 1e9, Memory: s.Memory.Usage, MemoryLimit: s.Memory.Limit, PIDs: s.PIDs.Current}
	// Match Docker's working set calculation on cgroups v1 and v2.
	inactive := s.Memory.Stats.Inactive
	if total := s.Memory.Stats.TotalInactive; total != nil {
		inactive = *total
	}
	if inactive > 0 && inactive < out.Memory {
		out.Memory -= inactive
	}
	now, prev := s.CPU, s.Previous
	cores := now.Online
	if cores == 0 {
		cores = len(now.Usage.PerCPU)
	}
	if cores > 0 && prev.System > 0 && now.System > prev.System && now.Usage.Total >= prev.Usage.Total {
		percent := 100 * float64(cores) * float64(now.Usage.Total-prev.Usage.Total) / float64(now.System-prev.System)
		out.CPU = &percent
	}
	for _, op := range s.Block.Bytes {
		switch strings.ToLower(op.Op) {
		case "read":
			out.ReadBytes += op.Value
		case "write":
			out.WriteBytes += op.Value
		}
	}
	return out
}
