package chaos

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// ExperimentRecord 实验记录
type ExperimentRecord struct {
	UID            string        `json:"uid"`
	Status         string        `json:"status"`
	OriginalRequest CreateRequest `json:"original_request"`
	Err            string        `json:"err,omitempty"`
	CreateAt       time.Time     `json:"create_at"`
	UpdateAt       time.Time     `json:"update_at"`
}

// ExperimentStore 实验记录存储（内存 map + JSON 文件持久化）
type ExperimentStore struct {
	mu       sync.RWMutex
	records  map[string]*ExperimentRecord
	filePath string
}

// NewExperimentStore 创建实验记录存储
func NewExperimentStore() *ExperimentStore {
	s := &ExperimentStore{
		records:  make(map[string]*ExperimentRecord),
		filePath: "chaos_experiments.json",
	}
	s.loadFromDisk()
	return s
}

// Set 设置实验记录
func (s *ExperimentStore) Set(uid string, req CreateRequest, status string, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if existing, ok := s.records[uid]; ok {
		existing.Status = status
		existing.Err = errMsg
		existing.UpdateAt = now
	} else {
		s.records[uid] = &ExperimentRecord{
			UID:            uid,
			Status:         status,
			OriginalRequest: req,
			Err:            errMsg,
			CreateAt:       now,
			UpdateAt:       now,
		}
	}
	s.saveToDisk()
}

// Get 获取实验记录
func (s *ExperimentStore) Get(uid string) *ExperimentRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if record, ok := s.records[uid]; ok {
		return record
	}
	return nil
}

// List 列出所有实验记录
func (s *ExperimentStore) List() []ExperimentInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]ExperimentInfo, 0, len(s.records))
	for _, record := range s.records {
		result = append(result, ExperimentInfo{
			UID:      record.UID,
			Status:   record.Status,
			Target:   record.OriginalRequest.Target,
			Action:   record.OriginalRequest.Action,
			CreateAt: record.CreateAt.Format(time.RFC3339),
		})
	}
	return result
}

// ScheduleAutoDestroy 注册超时自动销毁
func (s *ExperimentStore) ScheduleAutoDestroy(uid string, timeout string, destroyFn func(string) error) {
	seconds, err := parseTimeout(timeout)
	if err != nil || seconds <= 0 {
		return
	}
	go func() {
		timer := time.NewTimer(time.Duration(seconds) * time.Second)
		defer timer.Stop()
		<-timer.C
		if err := destroyFn(uid); err != nil {
			s.Set(uid, CreateRequest{}, StatusError, "auto destroy failed: "+err.Error())
		} else {
			s.mu.Lock()
			if record, ok := s.records[uid]; ok {
				record.Status = StatusDestroyed
				record.UpdateAt = time.Now()
				s.saveToDisk()
			}
			s.mu.Unlock()
		}
	}()
}

// loadFromDisk 从磁盘加载实验记录
func (s *ExperimentStore) loadFromDisk() {
	data, err := os.ReadFile(s.filePath)
	if err != nil {
		return
	}
	var records map[string]*ExperimentRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return
	}
	s.mu.Lock()
	s.records = records
	s.mu.Unlock()
}

// saveToDisk 持久化实验记录到磁盘
func (s *ExperimentStore) saveToDisk() {
	data, err := json.MarshalIndent(s.records, "", "  ")
	if err != nil {
		return
	}
	os.WriteFile(s.filePath, data, 0644)
}

// parseTimeout 解析超时时间，支持纯数字（秒）和 Go duration 格式
func parseTimeout(timeout string) (int64, error) {
	// 尝试解析为秒数
	if seconds, err := strconvParseInt(timeout); err == nil {
		return seconds, nil
	}
	// 尝试解析为 Go duration
	if d, err := time.ParseDuration(timeout); err == nil {
		return int64(d.Seconds()), nil
	}
	return 0, nil
}

// strconvParseInt 封装 strconv.ParseInt
func strconvParseInt(s string) (int64, error) {
	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, nil
		}
		n = n*10 + int64(c-'0')
	}
	if s == "" {
		return 0, nil
	}
	return n, nil
}
