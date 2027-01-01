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

package best_ip

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/ip_tester"
)

type IPDetail struct {
	IP        netip.Addr `json:"ip"`
	FirstSeen int64      `json:"first_seen"`
}

type IPFamilyState struct {
	IPs          []netip.Addr
	History      map[netip.Addr]int64
	FastMap      map[netip.Addr]struct{}
	InitialCount int
	// is4 selects the address family this state holds. Entries of the other
	// family are rejected so a corrupted or hand-edited cache cannot produce
	// A records with 16-byte payloads (or AAAA records with 4-byte payloads).
	is4 bool
	mu  sync.RWMutex
}

// NewIPFamilyState returns an empty state for IPv4 when is4 is true and for
// IPv6 otherwise.
func NewIPFamilyState(is4 bool) *IPFamilyState {
	return &IPFamilyState{
		History: make(map[netip.Addr]int64),
		FastMap: make(map[netip.Addr]struct{}),
		is4:     is4,
	}
}

// InitFromCache replaces the state with the cached entries of this state's
// family. Invalid entries and entries of the other family are skipped.
func (s *IPFamilyState) InitFromCache(details []IPDetail) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.IPs = make([]netip.Addr, 0, len(details))
	s.History = make(map[netip.Addr]int64)
	s.FastMap = make(map[netip.Addr]struct{})

	for _, item := range details {
		ip := item.IP.Unmap()
		if !ip.IsValid() || ip.Is4() != s.is4 {
			continue
		}
		if _, exists := s.FastMap[ip]; exists {
			continue
		}
		s.IPs = append(s.IPs, ip)
		firstSeen := item.FirstSeen
		if firstSeen == 0 {
			// 旧缓存没有 first_seen 字段。
			firstSeen = time.Now().Unix()
		}
		s.History[ip] = firstSeen
		s.FastMap[ip] = struct{}{}
	}
	s.InitialCount = len(s.IPs)
}

func (s *IPFamilyState) ExportForCache() []IPDetail {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var details []IPDetail
	for _, ip := range s.IPs {
		fs := s.History[ip]
		if fs == 0 {
			fs = time.Now().Unix()
		}
		details = append(details, IPDetail{IP: ip, FirstSeen: fs})
	}
	return details
}

// ReplaceAll keeps the previous state when the new result is empty.
func (s *IPFamilyState) ReplaceAll(newResults []ip_tester.IPResult, now int64) ([]string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	newIPs := make([]netip.Addr, 0, len(newResults))
	newHistory := make(map[netip.Addr]int64)
	newFastMap := make(map[netip.Addr]struct{})
	var newLogs []string
	var deadLogs []string

	for _, res := range newResults {
		ip := res.IP.Unmap()
		if !ip.IsValid() || ip.Is4() != s.is4 {
			continue
		}
		if _, exists := newFastMap[ip]; exists {
			continue
		}
		newIPs = append(newIPs, ip)
		newFastMap[ip] = struct{}{}

		var firstSeen int64
		if fs, ok := s.History[ip]; ok {
			newHistory[ip] = fs
			firstSeen = fs
		} else {
			newHistory[ip] = now
			firstSeen = now
		}

		uptime := time.Since(time.Unix(firstSeen, 0))
		logInfo := fmt.Sprintf("%s (%dms, %.2fMiB/s, alive:%s)",
			ip.String(),
			res.Latency.Milliseconds(),
			res.DownloadSpeed/1024/1024,
			formatDuration(uptime))

		if len(newLogs) < 5 {
			newLogs = append(newLogs, logInfo)
		}
	}

	// 新结果为空时旧池原样保留，本轮没有淘汰任何 IP。
	if len(newIPs) == 0 {
		return newLogs, nil
	}

	for ip, fs := range s.History {
		if _, exists := newHistory[ip]; !exists {
			if d := time.Since(time.Unix(fs, 0)); d > time.Hour {
				deadLogs = append(deadLogs, fmt.Sprintf("%s (lived: %s)", ip.String(), formatDuration(d)))
			}
		}
	}

	s.IPs = newIPs
	s.History = newHistory
	s.FastMap = newFastMap
	s.InitialCount = len(newIPs)

	return newLogs, deadLogs
}

func (s *IPFamilyState) UpdateHealthy(healthyIPs []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()

	healthy := make(map[netip.Addr]struct{}, len(healthyIPs))
	for _, ip := range healthyIPs {
		healthy[ip] = struct{}{}
	}

	// Keep the existing rank order for survivors; health probes finish out of
	// order and must not reshuffle the addresses returned by Exec.
	ordered := make([]netip.Addr, 0, len(healthyIPs))
	newHistory := make(map[netip.Addr]int64, len(healthyIPs))
	add := func(ip netip.Addr) {
		ordered = append(ordered, ip)
		if firstSeen, ok := s.History[ip]; ok {
			newHistory[ip] = firstSeen
		}
	}
	for _, ip := range s.IPs {
		if _, ok := healthy[ip]; !ok {
			continue
		}
		delete(healthy, ip)
		add(ip)
	}
	// Append newly seen healthy entries (if any) in the caller's order.
	for _, ip := range healthyIPs {
		if _, ok := healthy[ip]; !ok {
			continue
		}
		delete(healthy, ip)
		add(ip)
	}
	s.IPs = ordered
	s.History = newHistory
	s.FastMap = make(map[netip.Addr]struct{}, len(ordered))
	for _, ip := range ordered {
		s.FastMap[ip] = struct{}{}
	}
}

func (s *IPFamilyState) GetSnapshot() ([]netip.Addr, map[netip.Addr]int64, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ips := append([]netip.Addr(nil), s.IPs...)
	hist := make(map[netip.Addr]int64, len(s.History))
	for k, v := range s.History {
		hist[k] = v
	}
	return ips, hist, s.InitialCount
}

func (s *IPFamilyState) GetIPs() []netip.Addr {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]netip.Addr(nil), s.IPs...)
}

// TopIPs returns a copy of the first n addresses in rank order. n <= 0 or an
// empty state returns nil. Callers that answer a query only need the first
// few addresses, so they should not copy the whole pool.
func (s *IPFamilyState) TopIPs(n int) []netip.Addr {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if n <= 0 || len(s.IPs) == 0 {
		return nil
	}
	if n > len(s.IPs) {
		n = len(s.IPs)
	}
	return append([]netip.Addr(nil), s.IPs[:n]...)
}

func (s *IPFamilyState) Has(ip netip.Addr) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.FastMap[ip]
	return ok
}

func (s *IPFamilyState) IsEmpty() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.IPs) == 0
}
