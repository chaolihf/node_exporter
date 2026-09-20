package collector

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// AssetComponent 资产组件配置
type AssetComponent struct {
	Name            string   `json:"name"`
	CommandPatterns []string `json:"commandPatterns"`
	AssetIdPrefix   string   `json:"assetIdPrefix,omitempty"`
	Description     string   `json:"description,omitempty"`
}

// AssetOutputSettings 资产指标输出配置
type AssetOutputSettings struct {
	MetricName             string `json:"metricName"`
	IncludeFullProcessInfo bool   `json:"includeFullProcessInfo"`
	MinProcessCount        int    `json:"minProcessCount"`
	IncrementalCollection  bool   `json:"incrementalCollection"` // 是否启用增量采集（默认 true）
}

// AssetDiscoveryConfig 资产发现配置
type AssetDiscoveryConfig struct {
	Enabled        bool                `json:"enabled"`
	Components     []AssetComponent    `json:"components"`
	OutputSettings AssetOutputSettings `json:"outputSettings"`

	// 运行时缓存（优化性能）
	commandPatternIndex map[string]string // pattern -> component name
}

// NewAssetDiscoveryConfig 创建并初始化资产发现配置
func NewAssetDiscoveryConfig(configPath string) (*AssetDiscoveryConfig, error) {
	content, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			// 文件不存在时返回默认配置（启用）
			return getDefaultAssetDiscoveryConfig(), nil
		}
		return nil, fmt.Errorf("读取资产发现配置文件失败：%w", err)
	}

	// 解析 JSON
	var config AssetDiscoveryConfig
	if err := json.Unmarshal(content, &config); err != nil {
		return nil, fmt.Errorf("解析资产发现配置文件失败：%w", err)
	}

	// 设置默认值
	if config.OutputSettings.MetricName == "" {
		config.OutputSettings.MetricName = "node_asset_process"
	}
	if config.OutputSettings.MinProcessCount == 0 {
		config.OutputSettings.MinProcessCount = 1
	}

	// 构建命令模式索引（优化匹配性能）
	config.buildCommandPatternIndex()

	return &config, nil
}

// getDefaultAssetDiscoveryConfig 获取默认配置（启用状态）
func getDefaultAssetDiscoveryConfig() *AssetDiscoveryConfig {
	return &AssetDiscoveryConfig{
		Enabled: true,
		Components: []AssetComponent{
			{
				Name:            "nginx",
				CommandPatterns: []string{"/usr/sbin/nginx", "nginx"},
			},
			{
				Name:            "telepg",
				CommandPatterns: []string{"telepg", "postgres"},
			},
			{
				Name:            "teledb",
				CommandPatterns: []string{"teledb", "mysqld"},
			},
			{
				Name:            "zk",
				CommandPatterns: []string{"zookeeper", "QuorumPeerMain", "zkServer"},
			},
			{
				Name:            "redis",
				CommandPatterns: []string{"redis-server", "redis"},
			},
			{
				Name:            "doris",
				CommandPatterns: []string{"doris", "DorisBE", "DorisFE", "apache-doris"},
			},
		},
		OutputSettings: AssetOutputSettings{
			MetricName:             "node_asset_process",
			IncludeFullProcessInfo: false,
			MinProcessCount:        1,
			IncrementalCollection:  true, // 默认启用增量采集
		},
		commandPatternIndex: make(map[string]string),
	}
}

// buildCommandPatternIndex 构建命令模式索引
func (config *AssetDiscoveryConfig) buildCommandPatternIndex() {
	if config.commandPatternIndex == nil {
		config.commandPatternIndex = make(map[string]string)
	}

	for _, component := range config.Components {
		for _, pattern := range component.CommandPatterns {
			// 如果已存在，保留第一个匹配的组件（避免冲突）
			if _, exists := config.commandPatternIndex[pattern]; !exists {
				config.commandPatternIndex[pattern] = component.Name
			}
		}
	}
}

// FindComponentByCommand 根据命令查找组件（优化版本）
func (config *AssetDiscoveryConfig) FindComponentByCommand(command string) string {
	if command == "" || !config.Enabled {
		return ""
	}

	// 优先使用索引快速匹配
	for pattern, componentName := range config.commandPatternIndex {
		if strings.Contains(command, pattern) {
			return componentName
		}
	}

	// 降级到全量匹配（兼容旧配置）
	for _, component := range config.Components {
		for _, pattern := range component.CommandPatterns {
			if strings.Contains(command, pattern) {
				return component.Name
			}
		}
	}

	return ""
}

// IsEnabled 检查资产发现是否启用
func (config *AssetDiscoveryConfig) IsEnabled() bool {
	return config != nil && config.Enabled
}
