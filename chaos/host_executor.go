package chaos

import (
	"context"
	"fmt"
	"os/exec"
	"path"
	"sync"
	"syscall"
	"time"

	"github.com/chaosblade-io/chaosblade-spec-go/spec"
	"github.com/chaosblade-io/chaosblade-spec-go/util"
)

// HostExecutor 主机故障执行器
// 参考 chaosblade 主仓库 exec/os/executor.go 实现
// 通过调用 bin/chaos_os 子进程执行故障注入和恢复
type HostExecutor struct {
	mu sync.Mutex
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
	ctx := context.WithValue(context.Background(), spec.Uid, uid)

	response := e.exec(uid, ctx, req, false)
	if !response.Success {
		return uid, fmt.Errorf("create failed: %s", response.Err)
	}
	return uid, nil
}

// Destroy 执行主机故障恢复
func (e *HostExecutor) Destroy(uid string, req CreateRequest) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	ctx := spec.SetDestroyFlag(context.Background(), uid)
	ctx = context.WithValue(ctx, spec.Uid, uid)

	response := e.exec(uid, ctx, req, true)
	if !response.Success {
		return fmt.Errorf("destroy failed: %s", response.Err)
	}
	return nil
}

// exec 执行故障注入或恢复
// 参考 chaosblade exec/os/executor.go 的 Exec() 方法
func (e *HostExecutor) exec(uid string, ctx context.Context, req CreateRequest, isDestroy bool) *spec.Response {
	var mode string
	if isDestroy {
		mode = spec.Destroy
	} else {
		mode = spec.Create
	}

	// 构造命令参数
	argsArray := []string{mode, req.Target, req.Action, fmt.Sprintf("--uid=%s", uid)}
	for k, v := range req.Flags {
		if v == "" || k == "timeout" {
			continue
		}
		argsArray = append(argsArray, fmt.Sprintf("--%s=%s", k, v))
	}

	// 获取 chaos_os 二进制路径
	chaosOsBin := path.Join(util.GetProgramPath(), "bin", spec.ChaosOsBin)
	command := exec.CommandContext(ctx, chaosOsBin, argsArray...)

	// 悬挂型实验（如 CPU 满载）：启动后立即返回 PID
	if req.isProcessHang() && !isDestroy {
		if err := command.Start(); err != nil {
			return spec.ReturnFail(spec.OsCmdExecFailed,
				fmt.Sprintf("create experiment command start failed, %v", err))
		}
		command.SysProcAttr = &syscall.SysProcAttr{}
		return spec.ReturnSuccess(command.Process.Pid)
	}

	// 普通实验：同步执行，解析 JSON 响应
	output, err := command.CombinedOutput()
	outMsg := string(output)
	if err != nil {
		return spec.ReturnFail(spec.OsCmdExecFailed,
			fmt.Sprintf("command exec failed, %s", err.Error()))
	}
	return spec.Decode(outMsg, nil)
}

// isProcessHang 判断是否为悬挂型实验
func (r CreateRequest) isProcessHang() bool {
	// CPU 满载、内存占用等场景需要异步执行
	hangActions := map[string]bool{
		"fullload": true, // cpu fullload
		"memload":  true, // memory fill
	}
	return hangActions[r.Action]
}

// generateUID 生成实验 UID
func generateUID() string {
	return fmt.Sprintf("chaos-%d", time.Now().UnixNano())
}
