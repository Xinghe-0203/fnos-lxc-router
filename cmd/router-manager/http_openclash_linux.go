package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"fnos-router/internal/downloads"
	"fnos-router/internal/openclashmeta"
)

// A UI hint for the local rootfs slot only; never an integrity receipt.
type dependencyItem struct {
	downloads.Artifact
	InventoryPlugin string `json:"inventoryPlugin,omitempty"`
}

func (s *Server) dependencyCatalog() []dependencyItem {
	items := s.dl.Catalog()
	out := make([]dependencyItem, len(items))
	for i, a := range items {
		out[i].Artifact = a
		if !s.cfg.Demo && s.cfg.Runtime == "lxc" && a.ID == "local-rootfs-x86-64" && a.Cached {
			out[i].InventoryPlugin = openclashmeta.CachePlugin(a.SHA256)
		}
	}
	return out
}

// Request-bound inventory only: no guest, paths, pins or URLs from HTTP.
func (s *Server) openClashInventory(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Demo || s.cfg.Runtime != "lxc" {
		failure(w, 409, "仅非演示 LXC 模式可核对本地离线清单")
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("X-Artifact-SHA256")) != 0 {
		failure(w, 400, "只核对当前缓存，不接受自定义参数")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	result, err := openclashmeta.CheckCurrent(ctx, s.dl)
	switch {
	case ctx.Err() != nil:
		failure(w, 408, "本次核对已取消或超时，没有可用结果")
	case errors.Is(err, downloads.ErrBusy), errors.Is(err, downloads.ErrPairChanged):
		failure(w, 409, "缓存正在处理或已经变化，请刷新后重新核对")
	case err != nil:
		failure(w, 422, "仅支持固定的 iStoreOS 派生根盘及对应插件，请核对两个缓存文件的版本、大小和摘要")
	default:
		jsonOut(w, 200, result)
	}
}
