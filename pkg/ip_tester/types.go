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
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package ip_tester

import (
	"net/http"
	"net/netip"
	"time"

	"go.uber.org/zap"
)

// Options 定义测速器的配置参数
type Options struct {
	TestURL            string        // 测速/HTTPing 地址
	TestPort           int           // 端口
	DownloadPort       int           // 下载测速端口；0 时使用 TestPort
	Routines           int           // 并发数
	MaxLatency         time.Duration // 延迟过滤上限
	MinLatency         time.Duration // 延迟过滤下限
	MaxLossRate        float32       // 丢包率过滤上限
	MinSpeed           float64       // 最低速度 (MiB/s)
	DownloadCount      int           // 下载测速样本数
	DownloadTime       time.Duration // 下载持续时间
	DisableDownload    bool          // 禁用下载
	MatchLocation      []string      // 地区过滤器
	Logger             *zap.Logger   // 用于记录内部日志
	InsecureSkipVerify bool          // 跳过 TLS 证书校验（自签/特殊源）
}

// IPResult 存储测速结果
type IPResult struct {
	IP            netip.Addr    `json:"ip"`
	Latency       time.Duration `json:"latency"`
	LossRate      float32       `json:"loss_rate"`
	DownloadSpeed float64       `json:"download_speed"`
	Location      string        `json:"location"`
}

// LocationParser 定义从 HTTP Header 解析位置的函数签名
type LocationParser func(http.Header) string

// ProbeResult 单次探测结果
type ProbeResult struct {
	Latency  time.Duration
	LossRate float32
	Location string
}
