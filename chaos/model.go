package chaos

// CreateRequest 故障注入请求
type CreateRequest struct {
	Target string            `json:"target"`           // 故障目标：cpu, network, disk, process 等
	Action string            `json:"action"`           // 故障动作：fullload, delay, loss, kill 等
	Flags  map[string]string `json:"flags,omitempty"`  // 故障参数：cpu-percent, interface, time 等
	Timeout string          `json:"timeout,omitempty"` // 超时时间（秒），超时后自动恢复
	K8s    *K8sTarget        `json:"k8s,omitempty"`    // K8s 目标信息，为空则主机场景
}

// K8sTarget K8s 环境目标信息
type K8sTarget struct {
	Pod       string `json:"pod"`                 // 目标 Pod 名称
	Namespace string `json:"namespace"`           // 命名空间，默认 default
	Container string `json:"container,omitempty"` // 容器名，默认 Pod 第一个容器
}

// DestroyRequest 故障恢复请求
type DestroyRequest struct {
	UID string `json:"uid"` // 实验 UID
}

// StatusResponse 状态查询响应
type StatusResponse struct {
	Success bool         `json:"success"`
	UID     string       `json:"uid,omitempty"`
	Status  string       `json:"status,omitempty"`  // Created, Destroyed, Error
	Target  string       `json:"target,omitempty"`
	Action  string       `json:"action,omitempty"`
	Err     string       `json:"err,omitempty"`
}

// ListResponse 实验列表响应
type ListResponse struct {
	Success    bool              `json:"success"`
	Experiments []ExperimentInfo `json:"experiments,omitempty"`
	Err        string            `json:"err,omitempty"`
}

// ExperimentInfo 实验信息
type ExperimentInfo struct {
	UID      string `json:"uid"`
	Status   string `json:"status"`
	Target   string `json:"target"`
	Action   string `json:"action"`
	CreateAt string `json:"create_at"`
}

// APIResponse 统一 API 响应
type APIResponse struct {
	Success bool   `json:"success"`
	UID     string `json:"uid,omitempty"`
	Err     string `json:"err,omitempty"`
}

// 实验状态常量
const (
	StatusCreated  = "Created"
	StatusDestroyed = "Destroyed"
	StatusError    = "Error"
)
