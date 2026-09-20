package chaos

import (
	"encoding/json"
	"net/http"
)

// Handler chaos HTTP handler
type Handler struct {
	config       *ChaosConfig
	experiments  *ExperimentStore
	hostExecutor *HostExecutor
	k8sExecutor  *K8sExecutor
}

// NewHandler 创建 chaos handler
func NewHandler(config *ChaosConfig) *Handler {
	h := &Handler{
		config:      config,
		experiments: NewExperimentStore(),
	}
	h.hostExecutor = NewHostExecutor()
	h.k8sExecutor = NewK8sExecutor(config.Kubeconfig)
	return h
}

// RegisterRoutes 注册 chaos 路由到 http.DefaultServeMux
func (h *Handler) RegisterRoutes() {
	mux := http.DefaultServeMux
	mux.HandleFunc("/chaos/create", h.authMiddleware(h.handleCreate))
	mux.HandleFunc("/chaos/destroy", h.authMiddleware(h.handleDestroy))
	mux.HandleFunc("/chaos/status", h.authMiddleware(h.handleStatus))
}

// authMiddleware chaos 路由专属认证中间件
// 两层认证：Basic Auth（可选） + Token（可选），都配置则都需要通过
func (h *Handler) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 第一层：chaos 独立 Basic Auth
		if h.config.BasicAuth.Username != "" {
			user, pass, ok := r.BasicAuth()
			if !ok || !h.config.CheckAuth(user, pass) {
				w.Header().Set("WWW-Authenticate", `Basic realm="chaos"`)
				writeError(w, http.StatusUnauthorized, "chaos authentication required")
				return
			}
		}
		// 第二层：token 校验
		if h.config.Token != "" {
			token := r.Header.Get("X-Chaos-Token")
			if token == "" {
				token = r.URL.Query().Get("token")
			}
			if !h.config.CheckToken(token) {
				writeError(w, http.StatusForbidden, "invalid token")
				return
			}
		}
		next(w, r)
	}
}

// handleCreate 处理故障注入请求
func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req CreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if req.Target == "" || req.Action == "" {
		writeError(w, http.StatusBadRequest, "target and action are required")
		return
	}

	var uid string
	var execErr error
	if req.K8s != nil {
		uid, execErr = h.k8sExecutor.Create(req)
	} else {
		uid, execErr = h.hostExecutor.Create(req)
	}
	if execErr != nil {
		h.experiments.Set(uid, req, StatusError, execErr.Error())
		writeJSON(w, APIResponse{Success: false, UID: uid, Err: execErr.Error()})
		return
	}
	h.experiments.Set(uid, req, StatusCreated, "")
	// 注册超时自动销毁
	if req.Timeout != "" {
		h.experiments.ScheduleAutoDestroy(uid, req.Timeout, func(uid string) error {
			return h.destroyByUID(uid, req)
		})
	}
	writeJSON(w, APIResponse{Success: true, UID: uid})
}

// handleDestroy 处理故障恢复请求
func (h *Handler) handleDestroy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req DestroyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	if req.UID == "" {
		writeError(w, http.StatusBadRequest, "uid is required")
		return
	}

	exp := h.experiments.Get(req.UID)
	if exp == nil {
		writeError(w, http.StatusNotFound, "experiment not found: "+req.UID)
		return
	}
	if err := h.destroyByUID(req.UID, exp.OriginalRequest); err != nil {
		writeJSON(w, APIResponse{Success: false, UID: req.UID, Err: err.Error()})
		return
	}
	h.experiments.Set(req.UID, exp.OriginalRequest, StatusDestroyed, "")
	writeJSON(w, APIResponse{Success: true, UID: req.UID})
}

// handleStatus 处理状态查询请求
func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	uid := r.URL.Query().Get("uid")
	if uid != "" {
		exp := h.experiments.Get(uid)
		if exp == nil {
			writeError(w, http.StatusNotFound, "experiment not found: "+uid)
			return
		}
		writeJSON(w, StatusResponse{
			Success: true,
			UID:     uid,
			Status:  exp.Status,
			Target:  exp.OriginalRequest.Target,
			Action:  exp.OriginalRequest.Action,
		})
		return
	}
	// 列出所有实验
	all := h.experiments.List()
	writeJSON(w, ListResponse{
		Success:     true,
		Experiments: all,
	})
}

// destroyByUID 根据场景类型执行恢复
func (h *Handler) destroyByUID(uid string, req CreateRequest) error {
	if req.K8s != nil {
		return h.k8sExecutor.Destroy(uid, req)
	}
	return h.hostExecutor.Destroy(uid, req)
}

// writeJSON 写 JSON 响应
func writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

// writeError 写错误响应
func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"err": msg})
}
