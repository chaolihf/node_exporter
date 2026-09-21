package chaos

import (
	"fmt"
	"sync"
	"time"
)

// HostExecutor 主机故障执行器
// 封装 chaosblade-exec-os 的 Executor，进程内调用，不依赖 blade CLI 二进制
type HostExecutor struct {
	mu       sync.Mutex
	executor interface{} // 待 Go 升级到 1.25+ 后改为 spec.Executor
}

// NewHostExecutor 创建主机故障执行器
func NewHostExecutor() *HostExecutor {
	return &HostExecutor{}
}

// Create 执行主机故障注入
func (e *HostExecutor) Create(req CreateRequest) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	uid := generateUID()
	executor := e.getExecutor()
	if executor == nil {
		return uid, fmt.Errorf("host executor not activated: requires Go 1.25+ and chaosblade-exec-os dependency")
	}

	// 以下代码待 Go 升级到 1.25+ 后激活
	// executor.SetChannel(channel.NewLocalChannel())
	// ctx := context.WithValue(context.Background(), spec.Uid, uid)
	// expModel := &spec.ExpModel{
	// 	Target:      req.Target,
	// 	ActionName:  req.Action,
	// 	ActionFlags: req.Flags,
	// }
	// response := executor.Exec(uid, ctx, expModel)
	// if !response.Success {
	// 	return uid, fmt.Errorf("create failed: %s", response.Err)
	// }
	return uid, nil
}

// Destroy 执行主机故障恢复
func (e *HostExecutor) Destroy(uid string, req CreateRequest) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	executor := e.getExecutor()
	if executor == nil {
		return fmt.Errorf("host executor not activated: requires Go 1.25+ and chaosblade-exec-os dependency")
	}

	// 以下代码待 Go 升级到 1.25+ 后激活
	// executor.SetChannel(channel.NewLocalChannel())
	// ctx := spec.SetDestroyFlag(context.Background(), uid)
	// ctx = context.WithValue(ctx, spec.Uid, uid)
	// expModel := &spec.ExpModel{
	// 	Target:      req.Target,
	// 	ActionName:  req.Action,
	// 	ActionFlags: req.Flags,
	// }
	// response := executor.Exec(uid, ctx, expModel)
	// if !response.Success {
	// 	return fmt.Errorf("destroy failed: %s", response.Err)
	// }
	return nil
}

// getExecutor 获取执行器实例
// 待 Go 升级到 1.25+ 后取消注释 import chaosblade-exec-os 并激活
func (e *HostExecutor) getExecutor() interface{} {
	if e.executor != nil {
		return e.executor
	}
	// 延迟加载：实际实现中通过 import osexec "github.com/chaosblade-io/chaosblade-exec-os/exec"
	// 然后 osexec.NewExecutor() 获取
	// 当前为框架代码，待 go.mod 依赖添加后激活
	return nil
}

// generateUID 生成实验 UID
func generateUID() string {
	return fmt.Sprintf("chaos-%d", time.Now().UnixNano())
}
