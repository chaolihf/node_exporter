package chaos

import (
	"os"
	"sync"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v2"
)

// ChaosConfig chaos 模块配置，从 --web.config.file 指定的 YAML 文件中解析
type ChaosConfig struct {
	BasicAuth  ChaosBasicAuth `yaml:"basic_auth"`
	Token       string         `yaml:"token"`
	Kubeconfig  string         `yaml:"kubeconfig"`
}

// ChaosBasicAuth chaos 路由专属 Basic Auth
type ChaosBasicAuth struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"` // bcrypt 哈希
}

var (
	configOnce sync.Once
	configInst *ChaosConfig
)

// LoadConfig 从 web.config.file 解析 chaos 配置段
// configFile 是 --web.config.file 指定的路径
func LoadConfig(configFile string) *ChaosConfig {
	configOnce.Do(func() {
		configInst = &ChaosConfig{}
		if configFile == "" {
			return
		}
		data, err := os.ReadFile(configFile)
		if err != nil {
			return
		}
		// 解析整个 YAML，只提取 chaos 段
		raw := make(map[string]interface{})
		if err := yaml.Unmarshal(data, &raw); err != nil {
			return
		}
		chaosRaw, ok := raw["chaos"]
		if !ok {
			return
		}
		chaosBytes, err := yaml.Marshal(chaosRaw)
		if err != nil {
			return
		}
		if err := yaml.Unmarshal(chaosBytes, configInst); err != nil {
			return
		}
	})
	return configInst
}

// CheckAuth 校验 Basic Auth 用户名和密码
func (c *ChaosConfig) CheckAuth(username, password string) bool {
	if c.BasicAuth.Username == "" {
		return true // 未配置则跳过
	}
	if username != c.BasicAuth.Username {
		return false
	}
	return bcrypt.CompareHashAndPassword(
		[]byte(c.BasicAuth.Password),
		[]byte(password),
	) == nil
}

// CheckToken 校验 token
func (c *ChaosConfig) CheckToken(token string) bool {
	if c.Token == "" {
		return true // 未配置则跳过
	}
	return token == c.Token
}

// HasAuth 校验是否配置了任何认证
func (c *ChaosConfig) HasAuth() bool {
	return c.BasicAuth.Username != "" || c.Token != ""
}
