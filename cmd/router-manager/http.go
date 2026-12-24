package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"fnos-router/internal/backup"
	"fnos-router/internal/downloads"
	"fnos-router/internal/guest"
	"fnos-router/internal/lxcprobe"
	"fnos-router/internal/lxcreview"
	"fnos-router/internal/lxcroot"
	"fnos-router/internal/panel"
	"fnos-router/internal/runtimevm"
)

type Config struct {
	Root, Prefix, Key, Runtime string
	Gateway, Demo, Live        bool
	fpk                        bool // set only after validating the package launch
}

type Instance struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Bridge      string    `json:"bridge"`
	MAC         string    `json:"mac"`
	AddressMode string    `json:"addressMode"`
	Address     string    `json:"address,omitempty"`
	Gateway     string    `json:"gateway,omitempty"`
	DNS         []string  `json:"dns,omitempty"`
	MemoryMiB   int       `json:"memoryMiB"`
	VCPUs       int       `json:"vcpus"`
	ImageID     string    `json:"imageId,omitempty"`
	Manual      bool      `json:"manualSetup"`
	Imported    bool      `json:"imported,omitempty"`
	Disks       int       `json:"disks"`
	Hold        string    `json:"hold,omitempty"`
	TrialUntil  time.Time `json:"trialUntil,omitzero"`
	TrialID     string    `json:"trialId,omitempty"`
}

type Job struct {
	Target     string           `json:"target,omitempty"`
	Started    int64            `json:"started,omitempty"`
	Archive    *lxcroot.Archive `json:"archive,omitempty"`
	operation  string
	selection  string
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Status     string `json:"status"`
	Done       int64  `json:"done"`
	Total      int64  `json:"total"`
	Error      string `json:"error,omitempty"`
	finishedAt time.Time
	finished   chan struct{}
}

type Server struct {
	cfg        Config
	startedAt  time.Time
	vm         *runtimevm.Manager
	dl         *downloads.Manager
	mux        *http.ServeMux
	mu         sync.Mutex
	write      sync.Mutex
	jobs       map[string]*Job
	lxcWrites  map[string]bool
	jobContext context.Context
	cancelJobs context.CancelFunc
	demoStates map[string]runtimevm.Status
	watches    map[string]*time.Timer
	exporting  map[string]bool
	panelRead  func() guestObservation
	review     reviewGate
	rootProbe  func(context.Context) (rootEvidence, error)
	rootCheck  sync.Mutex
	lxcProbe   func(context.Context) lxcprobe.Report
	lxcBridges func(context.Context) ([]string, error)
	lxcPreview func(context.Context, string, guest.Network) (lxcprobe.Plan, error)
}

var slug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

func NewServer(cfg Config) (*Server, error) {
	if cfg.Runtime == "" {
		cfg.Runtime = "lxc"
	}
	if (cfg.Runtime != "lxc" && cfg.Runtime != "kvm") || (cfg.Live && (cfg.Runtime != "kvm" || cfg.Demo)) {
		return nil, errors.New("invalid runtime mode")
	}
	// The package launcher is not a way to select an experimental backend.
	if cfg.fpk && (!cfg.Gateway || cfg.Prefix != "/app/fnos-router" || cfg.Runtime != "lxc" || cfg.Demo || cfg.Live) {
		return nil, errors.New("invalid FPK runtime or gateway")
	}
	if len(cfg.Key) < 32 && !(cfg.fpk && cfg.Gateway) {
		return nil, errors.New("management key is missing")
	}
	for _, d := range []string{"instances", "exports", "downloads", "jobs"} {
		if err := os.MkdirAll(filepath.Join(cfg.Root, d), 0700); err != nil {
			return nil, err
		}
	}
	jobContext, cancelJobs := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, startedAt: time.Now(), vm: runtimevm.New(cfg.Root), dl: downloads.New(filepath.Join(cfg.Root, "downloads")), mux: http.NewServeMux(),
		jobs: map[string]*Job{}, demoStates: map[string]runtimevm.Status{}, watches: map[string]*time.Timer{}, exporting: map[string]bool{},
		lxcProbe: lxcprobe.Preflight, lxcBridges: lxcprobe.Bridges, lxcPreview: lxcprobe.PreviewNetwork,
		jobContext: jobContext, cancelJobs: cancelJobs}
	if cfg.fpk {
		s.panelRead = readPanelObservation
		s.review.client = lxcreview.Client{}
		reader := lxcprobe.ForFPK()
		s.lxcProbe, s.lxcPreview = reader.Preflight, reader.PreviewNetwork
		s.lxcBridges = func(ctx context.Context) ([]string, error) {
			return (lxcroot.Client{}).Bridges(ctx)
		}
	}
	web, err := fs.Sub(panel.Static, "static")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET /", http.FileServer(http.FS(web)))
	s.mux.HandleFunc("GET /api/v1/status", s.status)
	s.mux.HandleFunc("GET /api/v1/bridges", s.bridges)
	s.mux.HandleFunc("GET /api/v1/ovs/bridges", s.ovsBridges)
	s.mux.HandleFunc("GET /api/v1/lxc/archives", s.lxcArchives)
	s.mux.HandleFunc("GET /api/v1/lxc/archives/{kind}/{name}", s.lxcArchiveFile)
	s.mux.HandleFunc("GET /api/v1/lxc/archives/{kind}/{name}/digest", s.lxcArchiveDigest)
	s.mux.HandleFunc("POST /api/v1/lxc/snapshots/delete", s.lxcArchiveDelete)
	s.mux.HandleFunc("POST /api/v1/lxc/exports/delete", s.lxcArchiveDelete)
	s.mux.HandleFunc("POST /api/v1/lxc/import", s.lxcImport)
	s.mux.HandleFunc("POST /api/v1/lxc/plan", s.lxcPlan)
	s.mux.HandleFunc("GET /api/v1/dependencies", s.dependencies)
	s.mux.HandleFunc("POST /api/v1/dependencies/{id}/download", s.download)
	s.mux.HandleFunc("POST /api/v1/dependencies/{id}/verify", s.verifyArtifact)
	s.mux.HandleFunc("POST /api/v1/dependencies/{id}/import", s.importArtifact)
	s.mux.HandleFunc("POST /api/v1/dependency-sets/openclash/inventory", s.openClashInventory)
	s.mux.HandleFunc("POST /api/v1/dependency-sets/openwrt-24-ruby/download", s.downloadRuby24)
	s.mux.HandleFunc("POST /api/v1/dependency-sets/openwrt-24-ruby/verify", s.verifyRuby24)
	s.mux.HandleFunc("GET /api/v1/jobs/{id}", s.job)
	s.mux.HandleFunc("GET /api/v1/exports", s.listExports)
	s.mux.HandleFunc("GET /api/v1/exports/{id}", s.exportFile)
	s.mux.HandleFunc("GET /api/v1/instances", s.instances)
	s.mux.HandleFunc("GET /api/v1/lxc/review", s.lxcReview)
	s.mux.HandleFunc("POST /api/v1/lxc/review", s.lxcReview)
	s.mux.HandleFunc("POST /api/v1/lxc/offline/{action}", s.lxcReview)
	s.mux.HandleFunc("GET /api/v1/lxc/offline/result", s.lxcResult)
	s.mux.HandleFunc("POST /api/v1/instances", s.createInstance)
	s.mux.HandleFunc("POST /api/v1/instances/{id}/{action}", s.action)
	s.mux.HandleFunc("POST /api/v1/import", s.importInstance)
	if cfg.Live {
		s.write.Lock()
		s.recoverTrials()
		s.write.Unlock()
	} else if cfg.Demo && cfg.Runtime == "kvm" {
		// Demo connections exist only in memory. A persisted deadline after
		// restart does not correspond to any link we can confirm or withdraw.
		for _, x := range s.entries() {
			if !x.TrialUntil.IsZero() || x.TrialID != "" {
				if err := s.clearTrial(x); err != nil {
					return nil, errors.New("无法清理上次模拟试接状态")
				}
			}
		}
	}
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'; object-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		failure(w, 400, "no websocket endpoints")
		return
	}
	if s.cfg.Gateway {
		if v := r.Header.Values("X-Trim-Isadmin"); len(v) != 1 || v[0] != "true" {
			failure(w, http.StatusForbidden, "需要飞牛管理员身份")
			return
		}
		if r.URL.Path == s.cfg.Prefix {
			http.Redirect(w, r, s.cfg.Prefix+"/", http.StatusTemporaryRedirect)
			return
		}
		if !strings.HasPrefix(r.URL.Path, s.cfg.Prefix+"/") {
			failure(w, 404, "路径不属于本应用")
			return
		}
		if s.cfg.Prefix != "" {
			r = r.Clone(r.Context())
			r.URL.Path = strings.TrimPrefix(r.URL.Path, s.cfg.Prefix)
			r.URL.RawPath = ""
			if r.URL.Path == "" {
				r.URL.Path = "/"
			}
		}
	}
	if strings.HasPrefix(r.URL.Path, "/api/") && s.cfg.Key != "" {
		headers := r.Header.Values("Authorization")
		if len(headers) != 1 || !strings.HasPrefix(headers[0], "Bearer ") {
			failure(w, 401, "请输入管理密钥")
			return
		}
		got := strings.TrimPrefix(headers[0], "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.Key)) != 1 {
			failure(w, 401, "管理密钥错误或未登录")
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func jsonOut(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func failure(w http.ResponseWriter, status int, message string) {
	jsonOut(w, status, map[string]string{"error": message})
}
func decode(w http.ResponseWriter, r *http.Request, out any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("only one JSON record is allowed")
	}
	return nil
}
func randID(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func (s *Server) available() bool { return s.cfg.Runtime == "kvm" && (s.cfg.Live || s.cfg.Demo) }

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	var report any
	if s.cfg.Demo {
		report = map[string]any{"arch": "amd64", "ready": true, "checks": []map[string]any{{"id": "demo", "ok": true, "detail": "模拟，不会访问宿主网络"}}}
	} else if s.cfg.Runtime == "lxc" {
		rpt := s.lxcProbe(r.Context())
		if s.cfg.fpk && !s.cfg.Demo {
			if b, err := (lxcroot.Client{}).Bridges(r.Context()); err == nil {
				rpt = lxcprobe.OverlayBridges(rpt, b)
			}
		}
		report = rpt
	} else {
		report = s.vm.Preflight(r.Context())
	}
	observedAt := time.Now()
	result := map[string]any{
		"demo": s.cfg.Demo, "live": s.cfg.Live, "runtime": s.cfg.Runtime, "report": report,
		"observedAt": observedAt.UTC(), "managerUptimeSeconds": int64(observedAt.Sub(s.startedAt) / time.Second),
	}
	if s.cfg.Runtime == "lxc" && s.cfg.fpk && !s.cfg.Demo {
		result["archiveJobs"] = s.archiveJobs()
	}
	if probe := s.observeRoot(r); probe != nil {
		result["localBackend"] = probe
	}
	jsonOut(w, 200, result)
}

// ovsBridges returns the real host state of each OVS bridge (sysfs + OVSDB).
func (s *Server) ovsBridges(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Runtime != "lxc" || s.cfg.Demo || !s.cfg.fpk {
		failure(w, http.StatusConflict, "当前模式不提供 OVS 网桥详情")
		return
	}
	if r.URL.RawQuery != "" || r.ContentLength != 0 {
		failure(w, http.StatusBadRequest, "网桥详情不接受参数")
		return
	}
	items, err := (lxcroot.Client{}).OVSInfo(r.Context())
	if err != nil {
		failure(w, 503, "无法读取 OVS 网桥详情："+err.Error())
		return
	}
	if items == nil {
		items = []lxcroot.BridgeInfo{}
	}
	jsonOut(w, 200, items)
}

func (s *Server) bridges(w http.ResponseWriter, r *http.Request) {
	b, err := s.bridgesFor(r.Context())
	if err != nil {
		failure(w, 503, err.Error())
		return
	}
	jsonOut(w, 200, b)
}
func (s *Server) bridgesFor(ctx context.Context) ([]string, error) {
	if s.cfg.Demo {
		return []string{"ovs-demo-lan", "ovs-demo-test"}, nil
	}
	if s.cfg.Runtime == "lxc" {
		return s.lxcBridges(ctx)
	}
	return s.vm.Bridges(ctx)
}
func (s *Server) lxcPlan(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Runtime != "lxc" {
		failure(w, http.StatusConflict, "仅 LXC 模式提供容器网络规划")
		return
	}
	var x Instance
	if e := decode(w, r, &x); e != nil {
		failure(w, 400, "无效的网络参数")
		return
	}
	x.ID = "router-plan"
	if x.MAC == "" {
		x.MAC = mac()
	}
	if e := s.valid(r.Context(), x); e != nil {
		failure(w, 400, e.Error())
		return
	}
	if x.ImageID != "" {
		// A plan need not have a cached image. If it names one, require an
		// actual rootfs slot; the name is not evidence of image integrity.
		found := false
		for _, a := range s.dl.Catalog() {
			if a.ID == x.ImageID && a.Kind == "rootfs" {
				found = true
				break
			}
		}
		if !found {
			failure(w, 400, "请选择依赖清单中的 rootfs，或留空只核对网络")
			return
		}
	}
	if s.cfg.Demo {
		jsonOut(w, 200, map[string]any{"backend": "lxc", "bridge": x.Bridge, "isolated": true, "unprivileged": true, "steps": []string{"准备经过校验的 rootfs", "断网初始化来宾并检查 DHCP", "核对 TUN、TPROXY 和命名空间限制", "通过现有 OVS 试接，不写宿主机网络"}, "warnings": []string{"模拟计划，不执行实际命令"}})
		return
	}
	v, e := s.lxcPreview(r.Context(), x.Bridge, x.guestNetwork())
	if e != nil {
		failure(w, 409, e.Error())
		return
	}
	jsonOut(w, 200, v)
}

func (s *Server) dependencies(w http.ResponseWriter, r *http.Request) {
	jsonOut(w, 200, s.dependencyCatalog())
}
func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Demo {
		failure(w, 409, "演示模式不会下载实际文件")
		return
	}
	id := r.PathValue("id")
	task, err := s.launch("download", func(ctx context.Context, j *Job) (string, error) {
		_, err := s.dl.Download(ctx, id, func(done, total int64) { s.mu.Lock(); j.Done, j.Total = done, total; s.mu.Unlock() })
		return "", err
	})
	if err != nil {
		failure(w, 429, err.Error())
		return
	}
	jsonOut(w, 202, task)
}

// Authenticated, explicit and request-bound: disconnection or manager
// shutdown cancels the scan through serveManager's BaseContext.
func (s *Server) verifyArtifact(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Demo {
		failure(w, 409, "演示模式不校验真实缓存")
		return
	}
	if r.ContentLength != 0 || r.URL.RawQuery != "" || len(r.Header.Values("X-Artifact-SHA256")) != 0 {
		failure(w, 400, "校验只接受清单编号，不接受文件、摘要或其他参数")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	result, err := s.dl.Verify(ctx, r.PathValue("id"))
	// Never return os.PathError or decoder internals to a browser.
	switch {
	case err == nil:
		jsonOut(w, 200, result)
	case errors.Is(err, downloads.ErrUnknown):
		failure(w, 400, "仅支持清单内的固定发布物")
	case errors.Is(err, downloads.ErrBusy):
		failure(w, 409, "已有校验任务或该依赖正在处理，请稍后重试")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		failure(w, 408, "校验已取消或超时，结果未确认")
	case errors.Is(err, os.ErrNotExist):
		failure(w, 404, "未找到缓存文件，请刷新清单")
	case errors.Is(err, downloads.ErrChecksum):
		failure(w, 422, "缓存 SHA-256 与清单不符，文件未改写")
	case errors.Is(err, downloads.ErrSize):
		failure(w, 422, "缓存大小异常、文件已变化或解压超限")
	default:
		failure(w, 422, "无法安全读取缓存或结构检查未通过")
	}
}

func (s *Server) importArtifact(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Demo {
		failure(w, 409, "演示模式不缓存真实镜像")
		return
	}
	id := r.PathValue("id")
	sha := r.Header.Get("X-Artifact-SHA256")
	if _, err := s.dl.Import(r.Context(), id, sha, http.MaxBytesReader(w, r.Body, 4<<30)); err != nil {
		failure(w, 400, err.Error())
		return
	}
	jsonOut(w, 200, map[string]bool{"imported": true})
}

func (s *Server) launch(kind string, run func(context.Context, *Job) (string, error)) (Job, error) {
	return s.launchJob(Job{Kind: kind}, run)
}

func (s *Server) launchJob(spec Job, run func(context.Context, *Job) (string, error)) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobContext.Err() != nil {
		return Job{}, errors.New("管理器正在停止，未启动新任务")
	}
	if spec.Target != "" {
		if spec.operation != "" {
			for _, j := range s.jobs {
				if j.operation == spec.operation {
					if j.Target != spec.Target || j.Kind != spec.Kind || j.selection != spec.selection {
						return Job{}, errors.New("操作编号已用于其他请求，请刷新核实")
					}
					return *j, nil
				}
			}
		}
		if s.lxcWrites[spec.Target] {
			return Job{}, errors.New("该容器正在执行操作，请稍后刷新")
		}
		for _, j := range s.jobs {
			if j.Target != "" && j.Status == "running" {
				return Job{}, errors.New("已有归档任务，请等待完成后再操作")
			}
		}
	}
	const maxRememberedJobs = 80
	running := 0
	var oldest *Job
	for _, j := range s.jobs {
		if j.Status == "running" {
			running++
		} else if oldest == nil || j.finishedAt.Before(oldest.finishedAt) {
			oldest = j
		}
	}
	if running >= 2 {
		return Job{}, errors.New("当前队列已满")
	}
	if len(s.jobs) >= maxRememberedJobs {
		if oldest == nil {
			return Job{}, errors.New("当前队列已满")
		}
		delete(s.jobs, oldest.ID)
	}
	j := &spec
	j.ID, j.Status, j.finished = randID(12), "running", make(chan struct{})
	if j.Target != "" {
		j.Started = time.Now().UnixMilli()
	}
	s.jobs[j.ID] = j
	initial := *j
	go func() {
		ctx, done := context.WithTimeout(s.jobContext, 3*time.Hour)
		defer done()
		e := ctx.Err()
		if e == nil {
			_, e = run(ctx, j)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		defer close(j.finished)
		j.finishedAt = time.Now()
		if e != nil {
			j.Status = "failed"
			if j.Target != "" && errors.Is(e, lxcroot.ErrUnconfirmed) {
				j.Status = "unconfirmed"
			}
			j.Error = e.Error()
		} else {
			j.Status = "done"
		}
	}()
	return initial, nil
}

// Gate new launches and snapshot the existing ones under the same mutex.
// Waiting outside the lock allows each job to clean up and publish its status.
func (s *Server) stopJobs() []<-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelJobs()
	var running []<-chan struct{}
	if done := s.review.draining(); done != nil {
		running = append(running, done)
	}
	for _, j := range s.jobs {
		if j.Status == "running" {
			running = append(running, j.finished)
		}
	}
	return running
}
func (s *Server) jobInfo(id string) (Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return Job{}, false
	}
	return *j, true
}
func (s *Server) job(w http.ResponseWriter, r *http.Request) {
	j, ok := s.jobInfo(r.PathValue("id"))
	if !ok {
		failure(w, 404, "找不到任务")
		return
	}
	jsonOut(w, 200, j)
}
func (s *Server) instanceDir(id string) string { return filepath.Join(s.cfg.Root, "instances", id) }
func (s *Server) read(id string) (Instance, error) {
	var x Instance
	if !slug.MatchString(id) {
		return x, errors.New("实例 ID 不合法")
	}
	b, err := os.ReadFile(filepath.Join(s.instanceDir(id), "instance.json"))
	if err != nil {
		return x, err
	}
	if err = json.Unmarshal(b, &x); err != nil {
		return x, err
	}
	if x.ID != id {
		return x, errors.New("实例清单 ID 不匹配")
	}
	return x, nil
}
func (s *Server) save(x Instance) error {
	d := s.instanceDir(x.ID)
	b, err := json.MarshalIndent(x, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(d, ".instance-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(d, "instance.json"))
}
func (s *Server) entries() []Instance {
	files, _ := os.ReadDir(filepath.Join(s.cfg.Root, "instances"))
	a := []Instance{}
	for _, f := range files {
		if f.IsDir() {
			if x, e := s.read(f.Name()); e == nil {
				a = append(a, x)
			}
		}
	}
	sort.Slice(a, func(i, j int) bool { return a[i].ID < a[j].ID })
	return a
}
func (s *Server) instances(w http.ResponseWriter, r *http.Request) {
	// The instances directory contains KVM manifests only. Never read it
	// for LXC, even if an operator reused a previous data directory.
	if s.cfg.Runtime == "lxc" {
		if r.URL.RawQuery != "" || r.ContentLength != 0 {
			failure(w, http.StatusBadRequest, "实例状态不接受指定目标或参数")
			return
		}
		view := map[string]any{"runtime": "lxc", "instances": []lxcroot.InstanceView{},
			"instanceControl": "unavailable", "guest": s.lxcObservation()}
		if s.cfg.fpk && !s.cfg.Demo {
			items, storage, err := (lxcroot.Client{}).LXCList(r.Context())
			if err != nil {
				view["warning"] = "无法读取本机 LXC 容器列表：" + err.Error()
			} else {
				if items == nil {
					items = []lxcroot.InstanceView{}
				}
				view["instances"], view["instanceControl"], view["storage"] = items, "local", storage
				// The panel no longer guesses guest state: report the first
				// managed container actually observed on this host.
				now := time.Now().UnixMilli()
				guest := guestObservation{Source: "local-lxc", State: "unknown", Reason: "no-container"}
				if len(items) > 0 {
					first := items[0]
					guest.State, guest.Reason = first.State, "observed"
					if first.State != "running" && first.State != "stopped" {
						guest.State = "unknown"
					}
					guest.ObservedAtMS, guest.CheckedAtMS = now, now
				}
				view["guest"] = guest
			}
		}
		if s.reviewAllowed() {
			view["reviewProtocol"] = lxcreview.Protocol
		}
		jsonOut(w, http.StatusOK, view)
		return
	}
	data := s.entries()
	states := map[string]runtimevm.Status{}
	var portsErr error
	if s.cfg.Demo {
		s.mu.Lock()
		for id, v := range s.demoStates {
			states[id] = v
		}
		s.mu.Unlock()
	} else if s.cfg.Live {
		var t []runtimevm.Status
		t, portsErr = s.vm.List(r.Context())
		for _, v := range t {
			states[v.ID] = v
		}
	}
	view := make([]map[string]any, 0, len(data))
	for _, x := range data {
		state := states[x.ID]
		if state.State == "" {
			state.State = "unknown"
			if s.cfg.Demo || x.Hold != "" {
				state.State = "stopped"
			}
		}
		view = append(view, map[string]any{"config": x, "state": state.State, "connected": state.Connected})
	}
	v := map[string]any{"runtime": "kvm", "instances": view}
	if portsErr != nil {
		v["warning"] = portsErr.Error()
	}
	jsonOut(w, 200, v)
}
func (x Instance) guestNetwork() guest.Network {
	return guest.Network{MAC: x.MAC, AddressMode: x.AddressMode, Address: x.Address, Gateway: x.Gateway, DNS: x.DNS}
}
func (s *Server) valid(ctx context.Context, x Instance) error {
	if !slug.MatchString(x.ID) || len(strings.TrimSpace(x.Name)) == 0 || len([]rune(x.Name)) > 60 {
		return errors.New("名称或实例 ID 无效")
	}
	if x.MemoryMiB < 128 || x.MemoryMiB > 8192 || x.VCPUs < 1 || x.VCPUs > 8 {
		return errors.New("内存应为 128–8192 MiB，CPU 为 1–8")
	}
	b, err := s.bridgesFor(ctx)
	if err != nil {
		return err
	}
	for _, v := range b {
		if v == x.Bridge {
			return guest.Validate(x.guestNetwork())
		}
	}
	return errors.New("请选择仍存在的 OVS 网桥")
}
func mac() string {
	r := randID(4)
	return fmt.Sprintf("02:7f:%s:%s:%s:%s", r[0:2], r[2:4], r[4:6], r[6:8])
}
func (s *Server) createInstance(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Runtime == "lxc" {
		s.createLXCInstance(w, r)
		return
	}
	if s.cfg.Runtime != "kvm" {
		failure(w, http.StatusConflict, lxcNoControl)
		return
	}
	if !s.available() {
		failure(w, 409, "预览包不允许创建真实虚拟机")
		return
	}
	var x Instance
	if err := decode(w, r, &x); err != nil {
		failure(w, 400, "无效的实例参数")
		return
	}
	x.ID = "router-" + randID(5)
	x.MAC = strings.ToLower(strings.TrimSpace(x.MAC))
	if x.MAC == "" {
		x.MAC = mac()
	}
	x.Manual = false
	x.Imported = false
	x.Disks = 1
	x.Hold = ""
	x.TrialUntil = time.Time{}
	x.TrialID = ""
	if err := s.valid(r.Context(), x); err != nil {
		failure(w, 400, err.Error())
		return
	}
	task, err := s.launch("create", func(ctx context.Context, _ *Job) (string, error) {
		// Fresh random ID has an exclusively-created directory. Long image writes must
		// not block a different instance's timed network rollback.
		d := s.instanceDir(x.ID)
		if err := os.Mkdir(d, 0700); err != nil {
			return "", err
		}
		raw := filepath.Join(d, "disk0.raw")
		if s.cfg.Demo {
			if err := os.WriteFile(raw, make([]byte, 4096), 0600); err != nil {
				return "", err
			}
			x.Manual = true
			return "", s.save(x)
		}
		tmp := filepath.Join(d, ".source.raw")
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return "", err
		}
		defer os.Remove(tmp)
		err = s.dl.Extract(ctx, x.ImageID, f)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return "", err
		}
		err = guest.Prepare(ctx, tmp, raw, x.guestNetwork())
		if errors.Is(err, guest.ErrManual) {
			x.Manual = true
			err = guest.PrepareIsolated(ctx, tmp, raw, x.guestNetwork())
		}
		if err != nil {
			return "", err
		}
		if err = s.define(ctx, x); err != nil {
			return "", err
		}
		return "", s.save(x)
	})
	if err != nil {
		failure(w, 429, err.Error())
		return
	}
	jsonOut(w, 202, task)
}

func (s *Server) define(ctx context.Context, x Instance) error {
	if s.cfg.Demo {
		return nil
	}
	disks := make([]string, 0, x.Disks)
	for k := 0; k < x.Disks; k++ {
		disks = append(disks, filepath.Join(s.instanceDir(x.ID), fmt.Sprintf("disk%d.raw", k)))
	}
	if len(disks) == 0 {
		return errors.New("没有系统盘")
	}
	_, err := s.vm.Create(ctx, runtimevm.Spec{ID: x.ID, MAC: x.MAC, Bridge: x.Bridge, Disk: disks[0], ExtraDisks: disks[1:], MemoryMiB: x.MemoryMiB, VCPUs: x.VCPUs})
	return err
}

func (s *Server) current(ctx context.Context, id string) (runtimevm.Status, error) {
	if s.cfg.Demo {
		s.mu.Lock()
		defer s.mu.Unlock()
		v, ok := s.demoStates[id]
		if !ok {
			return runtimevm.Status{ID: id, State: "stopped"}, nil
		}
		return v, nil
	}
	status, err := s.vm.List(ctx)
	if err != nil {
		return runtimevm.Status{}, err
	}
	for _, v := range status {
		if v.ID == id {
			return v, nil
		}
	}
	return runtimevm.Status{}, errors.New("无法确认虚拟机状态")
}
func (s *Server) perform(ctx context.Context, x Instance, act string) error {
	if s.cfg.Demo {
		s.mu.Lock()
		defer s.mu.Unlock()
		v := s.demoStates[x.ID]
		v.ID, v.Bridge, v.MAC = x.ID, x.Bridge, x.MAC
		if v.State == "" {
			v.State = "stopped"
		}
		switch act {
		case "start":
			v.State, v.Connected = "running", false
		case "stop":
			v.State, v.Connected = "stopped", false
		case "connect":
			if v.State != "running" {
				return errors.New("实例尚未运行")
			}
			v.Connected = true
		case "disconnect":
			v.Connected = false
		}
		s.demoStates[x.ID] = v
		return nil
	}
	switch act {
	case "start":
		return s.vm.Start(ctx, x.ID)
	case "stop":
		return s.vm.Stop(ctx, x.ID)
	case "connect":
		return s.vm.Connect(ctx, x.ID)
	case "disconnect":
		return s.vm.Disconnect(ctx, x.ID)
	}
	return errors.New("unsupported operation")
}

func (s *Server) action(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Runtime == "lxc" {
		s.lxcInstanceAction(w, r)
		return
	}
	if s.cfg.Runtime != "kvm" {
		failure(w, http.StatusConflict, lxcNoControl)
		return
	}
	id, act := r.PathValue("id"), r.PathValue("action")
	var review struct{ Bridge, MAC string }
	var preflight struct{ DHCPDisabled, AddressChecked bool }
	var confirmation struct {
		TrialID string `json:"trialId"`
	}
	var bodyErr error
	// A slow request body must not hold the same lock as timed withdrawal.
	// The authorization, fresh instance state and deadline still gate use.
	if s.available() {
		switch act {
		case "review":
			bodyErr = decode(w, r, &review)
		case "connect":
			bodyErr = decode(w, r, &preflight)
		case "confirm":
			bodyErr = decode(w, r, &confirmation)
		}
	}
	s.write.Lock()
	defer s.write.Unlock()
	if r.Context().Err() != nil {
		failure(w, 409, "请求已取消")
		return
	}
	x, err := s.read(id)
	if err != nil {
		failure(w, 404, "实例不存在")
		return
	}
	// Console provisioning and inspected config are informational; no arbitrary remote shell API.
	if act == "console-plan" {
		if x.Imported {
			jsonOut(w, 200, map[string]string{"script": "", "check": guest.CheckScript})
			return
		}
		script, err := guest.ConsoleScript(x.guestNetwork())
		if err != nil {
			failure(w, 400, err.Error())
			return
		}
		jsonOut(w, 200, map[string]string{"script": script, "check": guest.CheckScript})
		return
	}
	if s.exporting[id] {
		failure(w, 409, "整机导出期间不能修改或启动此实例")
		return
	}
	if !s.available() {
		failure(w, 409, "预览包不执行真实实例操作")
		return
	}
	if act == "export" {
		s.exportInstance(w, r, x)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	switch act {
	case "review":
		if !x.Imported || x.Hold != "network" {
			err = errors.New("该实例无法在首版映射")
		} else if bodyErr != nil {
			err = bodyErr
		} else {
			x.Bridge = review.Bridge
			if strings.TrimSpace(review.MAC) != "" {
				x.MAC = strings.ToLower(strings.TrimSpace(review.MAC))
			}
			if e := s.valid(ctx, x); e != nil {
				err = e
			} else if e = s.define(ctx, x); e != nil {
				err = e
			} else {
				x.Hold = ""
				err = s.save(x)
			}
		}
	case "start":
		if x.Hold != "" {
			err = errors.New("导入后需先确认网桥；不支持的引导固件不得启动")
		} else {
			err = s.perform(ctx, x, act)
		}
	case "stop", "disconnect":
		if act == "stop" && !x.TrialUntil.IsZero() {
			err = s.perform(ctx, x, "disconnect")
			if err != nil {
				break
			}
			err = s.clearTrial(x)
			if err != nil {
				break
			}
		}
		err = s.perform(ctx, x, act)
		if err == nil && act == "disconnect" {
			err = s.clearTrial(x)
		}
	case "connect":
		if x.Hold != "" {
			err = errors.New("该实例需要映射和检查")
			break
		}
		if !x.TrialUntil.IsZero() {
			err = errors.New("已经有待确认的网络试接")
			break
		}
		st, stateErr := s.current(ctx, id)
		if stateErr != nil || st.State != "running" || st.Connected {
			err = errors.New("仅可试接正在运行且当前断网的实例")
			break
		}
		if bodyErr != nil || !preflight.DHCPDisabled || !preflight.AddressChecked {
			err = errors.New("先在来宾控制台核对 DHCP 已停、地址无冲突")
			break
		}
		x.TrialUntil = time.Now().Add(75 * time.Second)
		x.TrialID = randID(12)
		if err = s.save(x); err == nil {
			s.arm(x)
			err = s.perform(ctx, x, act)
		}
	case "confirm":
		if !time.Now().Before(x.TrialUntil) {
			err = errors.New("没有有效的网络试接")
		} else if bodyErr != nil || x.TrialID == "" || x.TrialID != confirmation.TrialID {
			err = errors.New("试接记录已变化，请刷新后核对")
		} else if st, e := s.current(ctx, id); e != nil || st.State != "running" ||
			!st.Connected || st.Bridge != x.Bridge || !strings.EqualFold(st.MAC, x.MAC) {
			err = errors.New("未能确认此实例的网卡已接入，不可保留")
		} else {
			err = s.keepTrial(ctx, x)
		}
	default:
		failure(w, 404, "未知操作")
		return
	}
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, 200, map[string]bool{"ok": true})
}

// Status lookup may have spent the rest of the trial while holding write.
// Do not cancel a queued withdrawal for a late or abandoned confirmation.
func (s *Server) keepTrial(ctx context.Context, x Instance) error {
	if ctx.Err() != nil || !time.Now().Before(x.TrialUntil) {
		return errors.New("确认已失效，保留自动撤回")
	}
	return s.clearTrial(x)
}

func (s *Server) stopTrialWatch(id string) {
	if t := s.watches[id]; t != nil {
		t.Stop()
		delete(s.watches, id)
	}
}

func (s *Server) clearTrial(x Instance) error {
	x.TrialUntil = time.Time{}
	x.TrialID = ""
	// Keep the live watchdog until the replacement manifest was published.
	if err := s.save(x); err != nil {
		return err
	}
	s.stopTrialWatch(x.ID)
	return nil
}

// arm and timer callbacks serialize on write, including timer publication
// for deadlines that already expired while the manager was stopped.
func (s *Server) arm(x Instance) {
	s.stopTrialWatch(x.ID)
	var timer *time.Timer
	timer = time.AfterFunc(time.Until(x.TrialUntil), func() {
		s.write.Lock()
		defer s.write.Unlock()
		s.trialFired(x, timer, s.expireTrial)
	})
	s.watches[x.ID] = timer
}

// Stop cannot recall a callback already waiting for write. Check timer
// identity before even reading the manifest: an unreadable new generation
// must never get its watchdog replaced by an old retry.
func (s *Server) trialFired(x Instance, timer *time.Timer, reconcile func(Instance) error) {
	if timer == nil || s.watches[x.ID] != timer {
		return
	}
	err := reconcile(x)
	if s.watches[x.ID] != timer {
		return
	}
	if err != nil {
		// A single bounded-rate retry, not an immediate reset to a past time.
		// Each attempt starts with a fresh manifest and ownership check.
		timer.Reset(5 * time.Second)
	} else {
		s.stopTrialWatch(x.ID)
	}
}

func sameTrial(a, b Instance) bool {
	return a.ID == b.ID && a.TrialID == b.TrialID &&
		!a.TrialUntil.IsZero() && a.TrialUntil.Equal(b.TrialUntil)
}

// Called under write. The timer snapshot is a comparison key only.
func (s *Server) expireTrial(x Instance) error {
	p, e := s.read(x.ID)
	if e != nil || !sameTrial(p, x) {
		return e
	}
	if p.Hold != "" || p.Bridge != x.Bridge || !strings.EqualFold(p.MAC, x.MAC) {
		return errors.New("试接接口记录不匹配，等待复查")
	}
	ctx, done := context.WithTimeout(context.Background(), 12*time.Second)
	defer done()
	switch {
	case s.cfg.Demo:
		st, err := s.current(ctx, p.ID)
		if err != nil || st.ID != p.ID || st.Bridge != p.Bridge || !strings.EqualFold(st.MAC, p.MAC) {
			return errors.New("模拟接口归属不明")
		}
		if st.Connected {
			e = s.perform(ctx, p, "disconnect")
		}
	case s.cfg.Live && s.cfg.Runtime == "kvm":
		e = s.vm.WithdrawTrial(ctx, p.ID, p.Bridge, p.MAC)
	default:
		return errors.New("预览模式禁止调整网络")
	}
	if e != nil {
		return e
	}
	// Even after a successful disconnect, never overwrite a different trial.
	q, e := s.read(x.ID)
	if e != nil || !sameTrial(q, x) {
		return e
	}
	if q.Hold != "" || q.Bridge != p.Bridge || !strings.EqualFold(q.MAC, p.MAC) {
		return errors.New("试接接口记录已变化，等待复查")
	}
	return s.clearTrial(q)
}

func (s *Server) recoverTrials() {
	for _, x := range s.entries() {
		if !x.TrialUntil.IsZero() {
			s.arm(x)
		}
	}
}

func (s *Server) exportInstance(w http.ResponseWriter, r *http.Request, x Instance) {
	state, err := s.current(r.Context(), x.ID)
	if err != nil || state.State != "stopped" || !x.TrialUntil.IsZero() {
		failure(w, 409, "先关机并结束试接，再导出整机")
		return
	}
	room, err := s.hasExportSlot()
	if err != nil {
		failure(w, 500, "无法核对导出目录，请保留现有归档")
		return
	}
	if !room {
		failure(w, 409, fmt.Sprintf("导出保留已达上限（%d 份），不会覆盖旧包", exportRetention))
		return
	}
	// The caller holds write while reserving this instance. Do not keep the global
	// lock while streams are compressed; other guests must still be able to disconnect.
	s.exporting[x.ID] = true
	j, err := s.launch("export", func(ctx context.Context, j *Job) (string, error) {
		defer func() {
			s.write.Lock()
			delete(s.exporting, x.ID)
			s.write.Unlock()
		}()
		st, e := s.current(ctx, x.ID)
		if e != nil || st.State != "stopped" {
			return "", errors.New("导出时虚拟机必须保持关机")
		}
		raw, e := json.Marshal(x)
		if e != nil {
			return "", e
		}
		d := s.instanceDir(x.ID)
		src := backup.Source{ID: x.ID, Settings: raw, Stopped: true, TempDir: filepath.Join(s.cfg.Root, "jobs")}
		efi := filepath.Join(d, "efi.vars")
		if info, statErr := os.Lstat(efi); statErr == nil {
			if !info.Mode().IsRegular() {
				return "", errors.New("EFI 文件必须是普通文件")
			}
			src.EFIPath = efi
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", statErr
		}
		for i := 0; i < x.Disks; i++ {
			src.Disks = append(src.Disks, backup.Disk{Path: filepath.Join(d, fmt.Sprintf("disk%d.raw", i)), Format: "raw"})
		}
		dir, e := s.openExportDir()
		if e != nil {
			return "", errors.New("无法核对导出目录")
		}
		defer dir.Close()
		p := filepath.Join(s.cfg.Root, "exports", j.ID+".fnrb")
		f, e := os.OpenFile(p+".partial", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return "", e
		}
		defer os.Remove(p + ".partial")
		if e = backup.Export(ctx, src, f); e == nil {
			e = f.Sync()
		}
		if ce := f.Close(); e == nil {
			e = ce
		}
		if e != nil {
			return "", e
		}
		if e = publishExport(dir, p); e != nil {
			return "", errors.New("无法确认归档已提交，已有归档不会被覆盖；请核对备份列表")
		}
		return p, nil
	})
	if err != nil {
		delete(s.exporting, x.ID)
		failure(w, 429, err.Error())
		return
	}
	jsonOut(w, 202, j)
}
func (s *Server) importInstance(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Runtime != "kvm" {
		failure(w, http.StatusConflict, lxcNoControl)
		return
	}
	if !s.available() {
		failure(w, 409, "预览包不执行真实实例操作")
		return
	}
	var x Instance
	id := "router-" + randID(5)
	// Imports stream into a fresh random ID with atomic commit, so no runtime
	// lock is held while an operator uploads a large backup.
	m, err := backup.ImportValidated(r.Context(), http.MaxBytesReader(w, r.Body, backup.MaxArchiveBytes), filepath.Join(s.cfg.Root, "instances"), id, func(m *backup.Manifest) error {
		if e := json.Unmarshal(m.Settings, &x); e != nil {
			return errors.New("实例设置不能读取")
		}
		if x.MemoryMiB < 128 || x.MemoryMiB > 8192 || x.VCPUs < 1 || x.VCPUs > 8 || len([]rune(x.Name)) > 60 || strings.TrimSpace(x.Name) == "" {
			return errors.New("导入实例参数不符合当前上限")
		}
		count := 0
		for _, f := range m.Files {
			if strings.HasPrefix(f.Name, "disk") {
				count++
			}
		}
		if count < 1 || count != x.Disks {
			return errors.New("归档磁盘数量与实例清单不符")
		}
		return nil
	})
	if err != nil {
		failure(w, 400, err.Error())
		return
	}
	x.ID, x.Imported, x.Hold, x.TrialUntil = id, true, "network", time.Time{}
	x.TrialID = ""
	x.Disks = 0
	for _, f := range m.Files {
		if strings.HasPrefix(f.Name, "disk") {
			x.Disks++
		}
		if f.Name == "efi.vars" {
			x.Hold = "firmware"
		}
	}
	if x.Disks == 0 {
		x.Hold = "firmware"
	}
	if err = s.save(x); err != nil {
		failure(w, 500, err.Error())
		return
	}
	jsonOut(w, 201, x)
}
