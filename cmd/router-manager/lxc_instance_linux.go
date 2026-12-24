package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"fnos-router/internal/downloads"
	"fnos-router/internal/lxcroot"
)

// createLXCInstance creates one stopped LXC container from a verified cached
// rootfs through the privileged helper. The package account never executes
// LXC itself and cannot choose host paths or arbitrary commands.
func (s *Server) createLXCInstance(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.fpk {
		failure(w, http.StatusConflict, lxcNoControl)
		return
	}
	if s.cfg.Demo {
		failure(w, http.StatusConflict, "演示模式不创建真实容器")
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
	x.Manual, x.Imported, x.Disks, x.Hold = false, false, 0, ""
	x.TrialUntil, x.TrialID = time.Time{}, ""
	if strings.TrimSpace(x.ImageID) == "" {
		failure(w, 400, "请先在依赖页下载或导入 rootfs")
		return
	}
	if err := s.valid(r.Context(), x); err != nil {
		failure(w, 400, err.Error())
		return
	}
	path, err := s.dl.Path(x.ImageID)
	if err != nil {
		failure(w, 400, "所选镜像未缓存或未通过校验："+err.Error())
		return
	}
	var artifact downloads.Artifact
	for _, a := range s.dl.Catalog() {
		if a.ID == x.ImageID {
			artifact = a
			break
		}
	}
	if artifact.ID == "" || (artifact.Kind != "rootfs" && artifact.Kind != "image") {
		failure(w, 400, "请选择已缓存的 rootfs 或系统盘镜像")
		return
	}
	spec := lxcroot.InstanceSpec{ID: x.ID, Name: strings.TrimSpace(x.Name), Bridge: x.Bridge, MAC: x.MAC,
		AddressMode: x.AddressMode, Address: x.Address, Gateway: x.Gateway, DNS: append([]string(nil), x.DNS...),
		MemoryMiB: x.MemoryMiB, VCPUs: x.VCPUs, ImageID: x.ImageID,
		ImagePath: path, ImageSHA256: artifact.SHA256, ImageSize: artifact.Size, ImageFormat: artifact.Format}
	task, err := s.launch("create", func(ctx context.Context, _ *Job) (string, error) {
		if err := (lxcroot.Client{}).LXCCreate(ctx, spec); err != nil {
			return "", err
		}
		return "", nil
	})
	if err != nil {
		failure(w, 429, err.Error())
		return
	}
	jsonOut(w, http.StatusAccepted, task)
}

func (s *Server) lxcInstanceAction(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.fpk {
		failure(w, http.StatusConflict, lxcNoControl)
		return
	}
	if s.cfg.Demo {
		failure(w, http.StatusConflict, "演示模式不执行真实容器操作")
		return
	}
	id, action := r.PathValue("id"), r.PathValue("action")
	switch action {
	case "configure", "start", "stop", "remove", "diagnose", "install", "export", "snapshot", "restore":
	default:
		failure(w, 409, "LXC 仅支持配置、启动、停止、删除、诊断、安装、导出、快照和恢复")
		return
	}
	if !managedIDRE.MatchString(id) {
		failure(w, 400, "无效的实例标识")
		return
	}
	switch action {
	case "export", "snapshot", "restore":
		s.lxcArchiveJob(w, r, id, action)
		return
	case "diagnose":
	default:
		if !s.beginInstanceWrite(id) {
			failure(w, 409, "该容器正在执行操作，请稍后刷新核实")
			return
		}
		defer s.endInstanceWrite(id)
	}
	switch action {
	case "configure":
		var settings lxcroot.Settings
		if r.URL.RawQuery != "" || decode(w, r, &settings) != nil || len(settings.Revision) != 64 {
			failure(w, 400, "配置无效，请刷新实例后重试")
			return
		}
		if err := (lxcroot.Client{}).LXCConfigure(r.Context(), id, settings); err != nil {
			failure(w, 409, err.Error())
			return
		}
		jsonOut(w, 200, map[string]any{"ok": true, "state": "stopped"})
		return
	case "install":
		s.lxcInstall(w, r, id)
		return
	}
	if action == "diagnose" {
		if r.ContentLength > 1024 || r.URL.RawQuery != "" {
			failure(w, 400, "诊断不接受附加参数")
			return
		}
		d, err := (lxcroot.Client{}).LXCDiagnose(r.Context(), id)
		if err != nil {
			failure(w, 409, err.Error())
			return
		}
		jsonOut(w, 200, d)
		return
	}
	if r.ContentLength > 1024 || r.Context().Err() != nil {
		failure(w, 400, "无效的实例操作请求")
		return
	}
	// Drain the fixed empty JSON object posted by the panel.
	if r.Body != nil {
		var discard [1025]byte
		n, _ := r.Body.Read(discard[:])
		if n > 1 {
			for i := 0; i < n; i++ {
				if discard[i] != ' ' && discard[i] != '\n' && discard[i] != '\r' && discard[i] != '\t' &&
					discard[i] != '{' && discard[i] != '}' {
					failure(w, 400, "实例操作不接受附加参数")
					return
				}
			}
		}
	}
	state, ready, err := (lxcroot.Client{}).LXCAction(r.Context(), id, action)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			failure(w, 404, "实例不存在")
			return
		}
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true, "state": state, "networkReady": ready})
}
