package lxcroot

import (
	"context"
	"errors"
	"time"
)

// GracefulStop is shared by the panel and the fnOS lifecycle controller.
// A timeout alone allows lxc-stop to send SIGKILL. Always request --nokill.
func GracefulStop(ctx context.Context, store, id string, state func() string, stop func(context.Context, ...string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch state() {
	case "stopped":
		return nil
	case "running":
	default:
		return errors.New("容器状态未确认，已阻止维护，请稍后重试")
	}
	child, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	if err := stop(child, "-P", store, "-n", id, "--nokill", "-t", "30"); err != nil || child.Err() != nil {
		return errors.New("容器正常关机失败或超时，未强制停止，已阻止维护，请核对来宾状态")
	}
	if state() != "stopped" || ctx.Err() != nil {
		return errors.New("未确认容器已关机，已阻止维护")
	}
	return nil
}
