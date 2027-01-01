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
	"net/netip"
	"os"

	"github.com/IrineSistiana/mosdns/v5/pkg/ip_tester"
	"go.uber.org/zap"
)

// familyBudgets 把单次扫描的候选地址预算分配给 IPv4/IPv6。
// 两族都配置时对半分，避免先加载的 IPv4 把 IPv6 的候选名额吃光。
func familyBudgets(hasV4, hasV6 bool, maxTotal int) (v4Max, v6Max int) {
	if maxTotal < 1 {
		maxTotal = 1
	}
	switch {
	case hasV4 && hasV6:
		v4Max = maxTotal / 2
		if v4Max < 1 {
			v4Max = 1
		}
		v6Max = maxTotal - v4Max
		if v6Max < 1 {
			if v4Max > 1 {
				v4Max--
				v6Max = 1
			} else {
				v6Max = 0
			}
		}
	case hasV4:
		v4Max = maxTotal
	case hasV6:
		v6Max = maxTotal
	}
	return
}

// samplesForFile 返回列表文件的取样上限；IPv6 使用独立配置。
func samplesForFile(isIPv6 bool, v4Samples, v6Samples int) int {
	if isIPv6 {
		return v6Samples
	}
	return v4Samples
}

// samplesForPrefix returns the per-prefix sample limit for the prefix's actual
// family, not the list it was loaded from.
func samplesForPrefix(prefix netip.Prefix, v4Samples, v6Samples int) int {
	if isIPv4Prefix(prefix) {
		return v4Samples
	}
	return v6Samples
}

// loadIPsFromFile reads a list file and fills the maps for the requested
// families. Lines for an unwanted family are ignored instead of stopping the
// whole file scan early.
func loadIPsFromFile(file, typ string, samples int, wantV4, wantV6 bool, v4Budget, v6Budget int, uniqueIPv4, uniqueIPv6 map[netip.Addr]struct{}, logger *zap.Logger) {
	if file == "" {
		return
	}
	f, err := os.Open(file)
	if err != nil {
		logger.Error("failed to open list file", zap.String("type", typ), zap.Error(err))
		return
	}
	defer f.Close()

	err = ip_tester.ParseIPsWithLimitFunc(f, samples, func(ip netip.Addr) bool {
		ip = ip.Unmap()
		if !ip.IsValid() {
			return true
		}
		if ip.Is4() {
			if wantV4 && len(uniqueIPv4) < v4Budget {
				uniqueIPv4[ip] = struct{}{}
			}
		} else if wantV6 && len(uniqueIPv6) < v6Budget {
			uniqueIPv6[ip] = struct{}{}
		}
		doneV4 := !wantV4 || len(uniqueIPv4) >= v4Budget
		doneV6 := !wantV6 || len(uniqueIPv6) >= v6Budget
		return !(doneV4 && doneV6)
	})
	if err != nil {
		logger.Error("failed to parse list file", zap.String("type", typ), zap.Error(err))
	}
}
