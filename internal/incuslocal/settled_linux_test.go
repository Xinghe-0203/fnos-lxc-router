package incuslocal

import (
	"errors"
	"net/http"
	"testing"
)

func TestInspectSettledIsReadOnlyAndRequiresQuiescence(t *testing.T) {
	for _, fault := range []string{"stopped", "running", "busy before", "busy after", "drift", "owner", "network", "missing", "policy"} {
		t.Run(fault, func(t *testing.T) {
			c, d := setup(t, fault != "missing")
			r := bound()
			c.pending[r.ID] = true
			d.running = fault == "running" || fault == "network"
			list, states := 0, 0
			c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet {
					t.Fatalf("mutation %s", req.Method)
				}
				if req.URL.Path == "/1.0/operations" {
					if req.URL.String() != "http://unix.socket/1.0/operations?project=fnos-router" {
						t.Fatal("incorrect project")
					}
					list++
					m := object{}
					if fault == "busy before" && list == 1 || fault == "busy after" && list == 2 {
						m["running"] = []string{opPath}
					}
					return response(200, object{"type": "sync", "status_code": 200, "metadata": m}), nil
				}
				return d.serve(req)
			})
			d.hook = func(path string, m object) {
				switch path {
				case "/1.0/projects/fnos-router":
					if fault == "policy" {
						m["config"].(map[string]string)["restricted.devices.nic"] = "allow"
					}
				case "/1.0/instances/" + r.Name():
					if fault == "owner" && states == 1 {
						m["config"].(map[string]string)[ownerKey] = "other"
					}
				case "/1.0/instances/" + r.Name() + "/state":
					states++
					if fault == "drift" {
						d.running = true
					}
					if fault == "network" {
						m["network"] = object{}
					}
				}
			}
			if _, err := c.InspectSettled(t.Context(), reservation()); !errors.Is(err, ErrRecord) || d.requests != 0 || list != 0 {
				t.Fatal("unpinned observation")
			}
			st, err := c.InspectSettled(t.Context(), r)
			if fault == "running" || fault == "stopped" {
				if err != nil || st.State != fault || st.UUID != r.UUID || states != 2 || list != 2 {
					t.Fatalf("not verified twice: %+v %v reads=%d idle=%d", st, err, states, list)
				}
			} else if err == nil || st != (Status{}) {
				t.Fatalf("accepted drift: %+v %v", st, err)
			}
			if !c.pending[r.ID] || len(d.changes) != 0 {
				t.Fatal("client mutation or quarantine was cleared")
			}
		})
	}
}
