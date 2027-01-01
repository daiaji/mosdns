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

// Package best_ip probes a pool of CDN addresses and answers A/AAAA queries
// with the fastest live ones. File layout:
//   - config.go: Args defaults, validation and option translation
//   - cache.go: JSON cache load/save and legacy format compatibility
//   - candidates.go: candidate budgets and list file loading
//   - loop.go: scan scheduling loop and startup retry backoff
//   - scan.go: the full scan task
//   - health.go: periodic health checks and download speed re-checks
//   - state.go: IP pool state, ranking and cache export
package best_ip

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ip_tester"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/netlist"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

const PluginType = "best_ip"
const legacyPluginType = "cf_best_ip"

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
	coremain.RegNewPluginFunc(legacyPluginType, Init, func() any { return new(Args) })
}

var _ data_provider.IPMatcherProvider = (*BestIP)(nil)

type BestIP struct {
	args         *Args
	logger       *zap.Logger
	mosdns       *coremain.Mosdns
	downloadPort int

	v4State *IPFamilyState
	v6State *IPFamilyState

	stateMu            sync.Mutex
	lastFullScan       time.Time
	lastSpeedCheckTime time.Time

	isRunning atomic.Bool

	// proberOverride and aliveOverride are test seams that replace real
	// network probing. Production code leaves both nil.
	proberOverride ip_tester.Prober
	aliveOverride  func(ctx context.Context, ip netip.Addr) bool
}

func Init(bp *coremain.BP, args any) (any, error) {
	a := args.(*Args)
	rawInterval := a.Interval
	rawPort := a.Port
	a.init()
	downloadPort := resolveDownloadPort(rawPort, a.DownloadURL)

	if err := a.validate(); err != nil {
		return nil, err
	}

	p := &BestIP{
		args:         a,
		logger:       bp.L(),
		mosdns:       bp.M(),
		downloadPort: downloadPort,
		v4State:      NewIPFamilyState(true),
		v6State:      NewIPFamilyState(false),
	}

	if rawInterval > 0 && rawInterval < minConfiguredInterval {
		p.logger.Warn("interval too small, raised to the lower bound", zap.Int("configured", rawInterval), zap.Int("effective", a.Interval))
	}
	if len(a.MatchLocation) > 0 && !a.EnableHTTPing {
		p.logger.Warn("match_location needs enable_httping: TCPing cannot resolve locations at the probe stage, and unknown locations count as a mismatch")
	}

	p.loadCache()

	// 挂载到 SafeClose，实现优雅退出
	bp.M().GetSafeClose().Attach(func(done func(), closeSignal <-chan struct{}) {
		defer done() // 通知主程序任务已结束
		p.startLoop(closeSignal)
	})

	return p, nil
}

func (p *BestIP) GetIPMatcher() netlist.Matcher {
	return p
}

// Match 实现 netlist.Matcher 接口
func (p *BestIP) Match(addr netip.Addr) bool {
	// Plugins may hand us a 16-byte IPv4 net.IP (net.IPv4, net.ParseIP),
	// which decodes as a 4-in-6 address whose Is4() is false. Normalize before
	// picking the family so resp_ip keeps matching those answers.
	addr = addr.Unmap()
	if addr.Is4() {
		return p.v4State.Has(addr)
	} else if addr.Is6() {
		return p.v6State.Has(addr)
	}
	return false
}

func (p *BestIP) Exec(ctx context.Context, qCtx *query_context.Context) error {
	q := qCtx.Q()
	if len(q.Question) != 1 {
		return nil
	}
	// 只应答 IN 类查询；CH/HS 等类别不该拿到合成出来的 IN 记录。
	if q.Question[0].Qclass != dns.ClassINET {
		return nil
	}
	qtype := q.Question[0].Qtype
	var ips []netip.Addr
	var rtype uint16

	if qtype == dns.TypeA {
		ips = p.v4State.TopIPs(p.args.ReturnCount)
		rtype = dns.TypeA
	} else if qtype == dns.TypeAAAA {
		ips = p.v6State.TopIPs(p.args.ReturnCount)
		rtype = dns.TypeAAAA
	}

	if len(ips) == 0 {
		return nil
	}

	r := new(dns.Msg)
	r.SetReply(q)
	r.Authoritative = true

	for _, ip := range ips {
		if rtype == dns.TypeA {
			rr := &dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: p.args.TTL},
				A:   ip.AsSlice(),
			}
			r.Answer = append(r.Answer, rr)
		} else if rtype == dns.TypeAAAA {
			rr := &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: p.args.TTL},
				AAAA: ip.AsSlice(),
			}
			r.Answer = append(r.Answer, rr)
		}
	}

	if len(r.Answer) > 0 {
		qCtx.SetResponse(r)
	}

	return nil
}

func (p *BestIP) downloadPortOrDefault() int {
	if p.downloadPort > 0 {
		return p.downloadPort
	}
	if p.args.Port > 0 {
		return p.args.Port
	}
	return defaultPortForURL(p.args.DownloadURL)
}
