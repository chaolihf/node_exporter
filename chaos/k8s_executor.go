package chaos

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"
)

// K8sExecutor K8s 故障执行器
// 通过 client-go pods/exec 在目标 Pod 内执行 blade 命令
// 不依赖 operator，自行实现 blade 分发和命令执行
type K8sExecutor struct {
	mu         sync.Mutex
	kubeconfig string
	clientset  *kubernetes.Clientset
	restConfig *rest.Config
}

// NewK8sExecutor 创建 K8s 故障执行器
func NewK8sExecutor(kubeconfig string) *K8sExecutor {
	return &K8sExecutor{
		kubeconfig: kubeconfig,
	}
}

// Create 在目标 Pod 内执行故障注入
func (e *K8sExecutor) Create(req CreateRequest) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if req.K8s == nil || req.K8s.Pod == "" {
		return "", fmt.Errorf("k8s target is required")
	}
	namespace := req.K8s.Namespace
	if namespace == "" {
		namespace = "default"
	}

	uid := generateUID()

	// 获取 K8s 客户端
	clientset, config, err := e.getClient()
	if err != nil {
		return uid, fmt.Errorf("get k8s client failed: %s", err)
	}

	// 分发 blade 到目标 Pod（如果尚未存在）
	err = e.deployBlade(clientset, config, req.K8s.Pod, namespace, req.K8s.Container)
	if err != nil {
		return uid, fmt.Errorf("deploy blade failed: %s", err)
	}

	// 在 Pod 内执行 blade create 命令
	args := e.buildCreateArgs(uid, req)
	output, err := e.execInPod(clientset, config, req.K8s.Pod, namespace, req.K8s.Container, args)
	if err != nil {
		return uid, fmt.Errorf("exec blade create failed: %s, output: %s", err, output)
	}
	return uid, nil
}

// Destroy 在目标 Pod 内执行故障恢复
func (e *K8sExecutor) Destroy(uid string, req CreateRequest) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if req.K8s == nil || req.K8s.Pod == "" {
		return fmt.Errorf("k8s target is required")
	}
	namespace := req.K8s.Namespace
	if namespace == "" {
		namespace = "default"
	}

	clientset, config, err := e.getClient()
	if err != nil {
		return fmt.Errorf("get k8s client failed: %s", err)
	}

	// 在 Pod 内执行 blade destroy 命令
	args := e.buildDestroyArgs(uid)
	output, err := e.execInPod(clientset, config, req.K8s.Pod, namespace, req.K8s.Container, args)
	if err != nil {
		return fmt.Errorf("exec blade destroy failed: %s, output: %s", err, output)
	}
	return nil
}

// getClient 获取 K8s 客户端连接
func (e *K8sExecutor) getClient() (*kubernetes.Clientset, *rest.Config, error) {
	if e.clientset != nil && e.restConfig != nil {
		return e.clientset, e.restConfig, nil
	}

	var config *rest.Config
	var err error
	if e.kubeconfig != "" {
		config, err = clientcmd.BuildConfigFromFlags("", e.kubeconfig)
	} else {
		// 尝试 in-cluster 配置
		config, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, nil, fmt.Errorf("build rest config failed: %s", err)
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, nil, fmt.Errorf("create clientset failed: %s", err)
	}

	e.clientset = clientset
	e.restConfig = config
	return clientset, config, nil
}

// deployBlade 分发 blade 二进制到目标 Pod
// 参考 operator 的 deployChaosBlade() 实现，通过 pods/exec + tar 流拷贝
func (e *K8sExecutor) deployBlade(clientset *kubernetes.Clientset, config *rest.Config,
	pod, namespace, container string) error {

	// 先检查 blade 是否已存在
	checkOutput, err := e.execInPod(clientset, config, pod, namespace, container,
		[]string{"test", "-f", "/opt/chaosblade/blade"})
	if err == nil && strings.TrimSpace(checkOutput) == "" {
		// blade 已存在，跳过分发
		return nil
	}

	// 分发 blade：通过 tar 流将本地 blade 包拷贝到 Pod 内
	// 实际实现中需要读取本地 blade 安装包路径，打成 tar 流
	// 参考 operator exec/model/copy.go 的 DeployToPod() 方法
	// 当前为框架代码，待集成时补充完整的 tar 流分发逻辑
	return fmt.Errorf("blade deployment not yet implemented, please pre-install blade in the target pod image")
}

// buildCreateArgs 构造 blade create 命令参数
func (e *K8sExecutor) buildCreateArgs(uid string, req CreateRequest) []string {
	args := []string{"/opt/chaosblade/blade", "create", req.Target, req.Action, "--uid", uid}
	for k, v := range req.Flags {
		if k == "timeout" || v == "" || v == "false" {
			continue
		}
		args = append(args, fmt.Sprintf("--%s=%s", k, v))
	}
	if req.Timeout != "" {
		args = append(args, "--timeout", req.Timeout)
	}
	return args
}

// buildDestroyArgs 构造 blade destroy 命令参数
func (e *K8sExecutor) buildDestroyArgs(uid string) []string {
	return []string{"/opt/chaosblade/blade", "destroy", uid}
}

// execInPod 在 Pod 内执行命令，返回标准输出
func (e *K8sExecutor) execInPod(clientset *kubernetes.Clientset, config *rest.Config,
	pod, namespace, container string, args []string) (string, error) {

	req := clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(pod).
		Namespace(namespace).
		SubResource("exec")
	req.Param("container", container)
	req.Param("stdout", "true")
	req.Param("stderr", "true")
	for _, arg := range args {
		req.Param("command", arg)
	}

	executor, err := remotecommand.NewSPDYExecutor(config, "POST", req.URL())
	if err != nil {
		return "", fmt.Errorf("create SPDY executor failed: %s", err)
	}

	var stdout, stderr bytes.Buffer
	err = executor.Stream(remotecommand.StreamOptions{
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		return stdout.String(), fmt.Errorf("%s", stderr.String())
	}
	return stdout.String(), nil
}

// getBladePath 获取本地 blade 安装路径
func getBladePath() string {
	// 尝试常见路径
	candidates := []string{
		"/opt/chaosblade/blade",
		path.Join("/opt/chaosblade", "blade"),
	}
	for _, p := range candidates {
		if _, err := readFileExists(p); err == nil {
			return p
		}
	}
	return ""
}

// readFileExists 检查文件是否存在
func readFileExists(path string) (bool, error) {
	// 使用 os.Stat 检查
	return false, fmt.Errorf("not implemented")
}

// makeTarStream 创建 blade 二进制的 tar 流
// 参考 operator exec/model/copy.go 的 makeTar() 方法
func makeTarStream(srcPath, destPath string) (io.Reader, error) {
	// 实际实现中通过 exec.Command("tar", "czf", "-", "-C", srcPath, ".")
	// 创建 tar.gz 流，通过 SPDY stdin 传到 Pod 内
	return nil, fmt.Errorf("not yet implemented")
}
