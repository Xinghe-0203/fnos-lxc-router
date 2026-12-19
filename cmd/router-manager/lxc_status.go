package main

const lxcNoControl = "LXC 不接受直接操作、控制台脚本或整机导入；单次核对须由本机管理员发起"

// Not an Instance: no script, trial, network identity, or action handle.
// An absent observation says nothing about whether a guest exists.
type guestObservation struct {
	Source       string `json:"source"`
	State        string `json:"state"`
	Reason       string `json:"reason"`
	ObservedAtMS int64  `json:"observedAtMs,omitempty"`
	CheckedAtMS  int64  `json:"checkedAtMs,omitempty"`
}

func (s *Server) lxcObservation() guestObservation {
	reason := "not-configured"
	switch {
	case s.cfg.Demo:
		reason = "demo"
	case !s.cfg.fpk:
		reason = "standalone"
	case s.panelRead != nil:
		return s.panelRead()
	}
	return guestObservation{Source: "none", State: "unknown", Reason: reason}
}
