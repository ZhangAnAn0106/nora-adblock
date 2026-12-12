package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// config 是 data/config 里与建表器有关的键。fix54r16 起环境变量
// 覆盖 config：脚本 dns egress 体检挑出的可用上游只 export env，
// 旧版建表器忽略 env、仍用 config 里被劫持的上游，queried 全 fail。
type config struct {
	Upstreams   []string // IPBLOCK_UPSTREAM [+ IPBLOCK_UPSTREAM2]，原样保留字符串写 state
	TTLMin      int      // IPBLOCK_TTL_MIN，clamp 下限 3600
	TTLMax      int      // IPBLOCK_TTL_MAX，clamp 下限 86400
	BudgetS     int      // IPBLOCK_BUDGET_S，单轮查询总预算（秒）
	Concurrency int      // IPBLOCK_CONCURRENCY
	AllowMax    int      // IPBLOCK_ALLOW_MAX，放行侧单轮最多新查的域名数
	IntervalH   int      // IPBLOCK_INTERVAL_H，只写 state 给脚本/面板看
}

func defaultConfig() config {
	return config{
		Upstreams:   []string{"223.5.5.5", "119.29.29.29"},
		TTLMin:      900, // fix55-taskB: 3600 留过期 CDN IP 太久，刷新频率提升配套
		TTLMax:      86400,
		BudgetS:     240,  // fix54r37: 与脚本 refresh 侧一致（预算下限 240s）
		Concurrency: 96,   // fix54r37: 与脚本 refresh 侧一致（默认 96）
		AllowMax:    6000, // fix55-taskB: 放行侧基数扩充（veto 覆盖）
		IntervalH:   2,    // fix55-taskB: 6h->2h，CDN IP 轮换跟得上
	}
}

// loadConfig 读 data/config；文件缺失或读不了就全用默认值
// （config 不计入 files_missing，原版 files_missing 只有五张名单）。
func loadConfig(dataDir string) config {
	cfg := defaultConfig()
	raw, err := os.ReadFile(filepath.Join(dataDir, "config"))
	if err != nil {
		return cfg
	}
	kv := parseConfigText(string(raw))

	up1, hasUp1 := kv["IPBLOCK_UPSTREAM"]
	up2, hasUp2 := kv["IPBLOCK_UPSTREAM2"]
	if hasUp1 && strings.TrimSpace(up1) != "" {
		cfg.Upstreams[0] = strings.TrimSpace(up1)
	}
	// IPBLOCK_UPSTREAM2 显式写空 = 不用第二个上游（实测语义）。
	// IPBLOCK_UPSTREAM 写空则回落默认值，避免一个上游都没有（推定）。
	if hasUp2 {
		if strings.TrimSpace(up2) == "" {
			cfg.Upstreams = cfg.Upstreams[:1]
		} else {
			cfg.Upstreams[1] = strings.TrimSpace(up2)
		}
	}

	if v, ok := configInt(kv, "IPBLOCK_TTL_MIN"); ok {
		cfg.TTLMin = v
	}
	if v, ok := configInt(kv, "IPBLOCK_TTL_MAX"); ok {
		cfg.TTLMax = v
	}
	// 实测：TTL_MIN 配 10→3600、配 7200→7200；TTL_MAX 配 20→86400、
	// 配 90000→90000。即 ttl_min=max(3600,v)、ttl_max=max(86400,v)（推定）。
	if cfg.TTLMin < 300 { // fix54r33: 旧下限1h留过期IP太久
		cfg.TTLMin = 300
	}
	if cfg.TTLMax < 86400 {
		cfg.TTLMax = 86400
	}
	if cfg.TTLMax < cfg.TTLMin {
		cfg.TTLMax = cfg.TTLMin // 推定：防 clamp 区间反转
	}

	if v, ok := configInt(kv, "IPBLOCK_BUDGET_S"); ok && v > 0 {
		cfg.BudgetS = v
	}
	if v, ok := configInt(kv, "IPBLOCK_CONCURRENCY"); ok && v > 0 {
		cfg.Concurrency = v
	}
	if cfg.Concurrency > 256 {
		cfg.Concurrency = 256 // r50: 上限 128->256（默认仍 96；只放行脚本/配置调高，不强制）
	}
	if v, ok := configInt(kv, "IPBLOCK_ALLOW_MAX"); ok && v >= 0 {
		cfg.AllowMax = v
	}
	if v, ok := configInt(kv, "IPBLOCK_INTERVAL_H"); ok && v >= 0 {
		cfg.IntervalH = v
	}
	// fix54r16: env 覆盖（脚本 egress 体检/预算/并发 export）。
	if v := strings.TrimSpace(os.Getenv("IPBLOCK_UPSTREAM")); v != "" {
		cfg.Upstreams[0] = v
	}
	if v, present := os.LookupEnv("IPBLOCK_UPSTREAM2"); present {
		if strings.TrimSpace(v) == "" {
			cfg.Upstreams = cfg.Upstreams[:1]
		} else if len(cfg.Upstreams) >= 2 {
			cfg.Upstreams[1] = strings.TrimSpace(v)
		} else {
			cfg.Upstreams = append(cfg.Upstreams, strings.TrimSpace(v))
		}
	}
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("IPBLOCK_BUDGET_S"))); err == nil && v > 0 {
		cfg.BudgetS = v
	}
	if cfg.BudgetS > 3600 {
		cfg.BudgetS = 3600 // 与脚本侧上限一致
	}
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("IPBLOCK_CONCURRENCY"))); err == nil && v > 0 {
		cfg.Concurrency = v
		if cfg.Concurrency > 256 {
			cfg.Concurrency = 256 // r50, see above
		}
	}
	return cfg
}

// parseConfigText 解析 KEY=VALUE：容忍行首/等号两侧空格、空行、
// # 全行注释、值后 " #..." 行内注释、值两侧引号。重复键后者胜（推定）。
func parseConfigText(text string) map[string]string {
	kv := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if i := strings.Index(val, " #"); i >= 0 {
			val = strings.TrimSpace(val[:i])
		}
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') ||
				(val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		if key != "" {
			kv[key] = val
		}
	}
	return kv
}

func configInt(kv map[string]string, key string) (int, bool) {
	s, ok := kv[key]
	if !ok {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, false
	}
	return v, true
}

// clampTTL 把 DNS 记录 TTL clamp 到 [TTLMin, TTLMax]。
func (c config) clampTTL(ttl uint32) int64 {
	v := int64(ttl)
	if v < int64(c.TTLMin) {
		v = int64(c.TTLMin)
	}
	if v > int64(c.TTLMax) {
		v = int64(c.TTLMax)
	}
	return v
}
