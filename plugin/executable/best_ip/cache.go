/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this library.  If not, see <http://www.gnu.org/licenses/>.
 */

package best_ip

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"go.uber.org/zap"
)

type cacheData struct {
	V4           ipDetailList `json:"v4"`
	V6           ipDetailList `json:"v6"`
	LastScanTime int64        `json:"last_scan_time"`
	// Timestamp 是旧版缓存的时间字段，仅在 last_scan_time 缺失时使用。
	Timestamp int64 `json:"timestamp"`
}

// ipDetailList 兼容旧缓存里的纯 IP 字符串数组。
type ipDetailList []IPDetail

func (l *ipDetailList) UnmarshalJSON(b []byte) error {
	var details []IPDetail
	if err := json.Unmarshal(b, &details); err == nil {
		for i := range details {
			details[i].IP = details[i].IP.Unmap()
		}
		*l = details
		return nil
	}
	var addrs []string
	if err := json.Unmarshal(b, &addrs); err != nil {
		return err
	}
	out := make([]IPDetail, 0, len(addrs))
	for _, s := range addrs {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("invalid cached ip %q: %w", s, err)
		}
		out = append(out, IPDetail{IP: addr.Unmap()})
	}
	*l = out
	return nil
}

// parseCacheData 解析新旧两种缓存格式。
func parseCacheData(b []byte) (cacheData, error) {
	var data cacheData
	if err := json.Unmarshal(b, &data); err != nil {
		return cacheData{}, err
	}
	if data.LastScanTime == 0 {
		data.LastScanTime = data.Timestamp
	}
	return data, nil
}

func (p *BestIP) loadCache() {
	if p.args.CacheFile == "" {
		return
	}
	b, err := os.ReadFile(p.args.CacheFile)
	if err != nil {
		if !os.IsNotExist(err) {
			p.logger.Error("failed to read cache", zap.String("file", p.args.CacheFile), zap.Error(err))
		}
		return
	}
	data, err := parseCacheData(b)
	if err != nil {
		p.logger.Error("failed to parse cache", zap.Error(err))
		return
	}

	p.v4State.InitFromCache(data.V4)
	p.v6State.InitFromCache(data.V6)

	p.stateMu.Lock()
	if data.LastScanTime > 0 {
		t := time.Unix(data.LastScanTime, 0)
		p.lastFullScan = t
		p.lastSpeedCheckTime = t
	} else {
		p.lastFullScan = time.Time{}
		p.lastSpeedCheckTime = time.Time{}
	}
	p.stateMu.Unlock()

	p.logger.Info("cache loaded", zap.Int("v4", len(p.v4State.GetIPs())), zap.Int("v6", len(p.v6State.GetIPs())))
}

func (p *BestIP) saveCache() {
	if p.args.CacheFile == "" {
		return
	}
	var scanTime int64
	p.stateMu.Lock()
	if !p.lastFullScan.IsZero() {
		scanTime = p.lastFullScan.Unix()
	}
	p.stateMu.Unlock()

	data := cacheData{
		LastScanTime: scanTime,
		V4:           ipDetailList(p.v4State.ExportForCache()),
		V6:           ipDetailList(p.v6State.ExportForCache()),
	}

	b, err := json.Marshal(data)
	if err != nil {
		p.logger.Error("failed to marshal cache", zap.Error(err))
		return
	}
	dir := filepath.Dir(p.args.CacheFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		p.logger.Error("failed to create cache directory", zap.String("file", p.args.CacheFile), zap.Error(err))
		return
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(p.args.CacheFile)+".tmp-*")
	if err != nil {
		p.logger.Error("failed to create cache temp file", zap.String("file", dir), zap.Error(err))
		return
	}
	tmpFile := f.Name()
	removeTemp := func() { _ = os.Remove(tmpFile) }
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		removeTemp()
		p.logger.Error("failed to write cache temp file", zap.String("file", tmpFile), zap.Error(err))
		return
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		removeTemp()
		p.logger.Error("failed to chmod cache temp file", zap.String("file", tmpFile), zap.Error(err))
		return
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		removeTemp()
		p.logger.Error("failed to sync cache temp file", zap.String("file", tmpFile), zap.Error(err))
		return
	}
	if err := f.Close(); err != nil {
		removeTemp()
		p.logger.Error("failed to close cache temp file", zap.String("file", tmpFile), zap.Error(err))
		return
	}
	if err := os.Rename(tmpFile, p.args.CacheFile); err != nil {
		removeTemp()
		p.logger.Error("failed to replace cache file", zap.String("file", p.args.CacheFile), zap.Error(err))
	}
}
