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

package cache

import (
	"bytes"
	"encoding/binary"
	"hash/maphash"
	"sort"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/cache"
	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
	"golang.org/x/exp/constraints"
)

type key string

var seed = maphash.MakeSeed()

// cacheKeyVersion is part of every key. Bump it whenever the key layout or
// the meaning of its parts changes so stale entries cannot collide.
const cacheKeyVersion = 5

// clientOptKeyTTLMask keeps only the EDNS version and the DO bit of the client
// OPT. The extended RCODE and the Z bits are not part of the query's meaning.
const clientOptKeyTTLMask = 0x00FF8000

func (k key) Sum() uint64 {
	return maphash.String(seed, string(k))
}

// isVolatileClientOpt reports whether an EDNS0 option can change between two
// otherwise identical queries of the same client and cannot affect the cached
// response body.
func isVolatileClientOpt(code uint16) bool {
	switch code {
	case dns.EDNS0PADDING, dns.EDNS0COOKIE, dns.EDNS0TCPKEEPALIVE:
		return true
	}
	return false
}

// packClientOptKey returns the key material of the client's OPT RR, or nil if
// the client did not send one.
//
// Only semantic fields are kept: the DO bit, the EDNS version and every option
// except the volatile ones (RFC 8467 padding is random per query; a cookie is
// tied to one client and never affects a cached answer). The advertised UDP
// payload size is dropped as well, because truncation happens per client after
// the cache (server_handler.EntryHandler). Packing the OPT inside a temporary
// DNS message is lossless for every EDNS0 implementation supported by
// miekg/dns, unlike an option's String method.
func packEDNS0Option(o dns.EDNS0) []byte {
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.Option = []dns.EDNS0{o}
	m := &dns.Msg{Extra: []dns.RR{opt}}
	b, err := m.Pack()
	if err != nil {
		return []byte(o.String())
	}
	return b
}

func normalizeEDNSOptions(opt *dns.OPT) {
	if opt == nil {
		return
	}
	options := opt.Option[:0]
	for _, o := range opt.Option {
		if isVolatileClientOpt(o.Option()) {
			continue
		}
		options = append(options, o)
	}
	// EDNS option order carries no meaning; normalize it so [ECS, NSID] and
	// [NSID, ECS] share one cache entry.
	sort.SliceStable(options, func(i, j int) bool {
		return options[i].Option() < options[j].Option()
	})
	// Multiple options may share one code (for example EDNS0_LOCAL). Order
	// between them is also meaningless, so sort equal-code groups by wire bytes.
	for i := 0; i < len(options); {
		j := i + 1
		for j < len(options) && options[j].Option() == options[i].Option() {
			j++
		}
		if j-i > 1 {
			type keyedOption struct {
				opt  dns.EDNS0
				wire []byte
			}
			group := make([]keyedOption, j-i)
			for k, o := range options[i:j] {
				group[k] = keyedOption{opt: o, wire: packEDNS0Option(o)}
			}
			sort.SliceStable(group, func(a, b int) bool {
				return bytes.Compare(group[a].wire, group[b].wire) < 0
			})
			for k := range group {
				options[i+k] = group[k].opt
			}
		}
		i = j
	}
	opt.Option = options
}

// normalizeOpt drops non-semantic OPT fields and normalizes option order.
func normalizeOpt(opt *dns.OPT) {
	if opt == nil {
		return
	}
	opt.SetUDPSize(0)
	opt.Hdr.Ttl &= clientOptKeyTTLMask
	normalizeEDNSOptions(opt)
}

func packClientOptKey(opt *dns.OPT) ([]byte, error) {
	if opt == nil {
		return nil, nil
	}

	keyOpt := dns.Copy(opt).(*dns.OPT)
	normalizeOpt(keyOpt)

	m := &dns.Msg{Extra: []dns.RR{keyOpt}}
	return m.Pack()
}

// getMsgKey returns a key for the query that is effective at the cache's
// current position in the sequence. It returns an empty string if the query
// should not be cached.
//
// The key includes the wire representation of the upstream query, minus its
// transaction ID. This accounts for the complete question, query flags, and
// EDNS options inserted by plugins before cache (notably ECS). Client EDNS is
// included separately because query_context keeps it outside Q(); see
// packClientOptKey for the fields that are used. ClientOpt() carries the
// original client OPT, including its raw ECS, so clients with different
// original ECS stay in separate cache entries even when a preceding plugin
// (for example ecs_handler) has normalized the effective query ECS.
func getMsgKey(qCtx *query_context.Context) string {
	q := qCtx.Q()
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		return ""
	}

	keyQuery := q.Copy()
	keyQuery.Id = 0
	keyQuery.Compress = false
	// QNAME comparison is case-insensitive (ASCII only per RFC 1035/4343);
	// normalize the copy used for the key so 0x20-randomized queries still
	// hit the cache.
	keyQuery.Question[0].Name = toLowerASCII(keyQuery.Question[0].Name)
	// The effective query OPT can be modified by plugins before cache. Drop
	// volatile options and normalize order just like the client OPT key.
	normalizeOpt(keyQuery.IsEdns0())
	queryWire, err := keyQuery.Pack()
	if err != nil {
		return ""
	}

	clientOptWire, err := packClientOptKey(qCtx.ClientOpt())
	if err != nil {
		return ""
	}

	// Length-prefixing makes the two wire messages unambiguous. Converting a
	// byte slice to string copies it, so the key remains valid after return.
	buf := make([]byte, 1+4+len(queryWire)+4+len(clientOptWire))
	buf[0] = cacheKeyVersion
	binary.BigEndian.PutUint32(buf[1:], uint32(len(queryWire)))
	offset := 5
	offset += copy(buf[offset:], queryWire)
	binary.BigEndian.PutUint32(buf[offset:], uint32(len(clientOptWire)))
	offset += 4
	copy(buf[offset:], clientOptWire)
	return string(buf)
}

// toLowerASCII lowercases only ASCII A-Z, as DNS label comparison is defined
// by RFC 1035/4343. It returns the original string without allocating when no
// uppercase ASCII byte is present.
func toLowerASCII(s string) string {
	for i := range len(s) {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

type item struct {
	resp           *dns.Msg
	storedTime     time.Time
	expirationTime time.Time
}

func copyNoOpt(m *dns.Msg) *dns.Msg {
	if m == nil {
		return nil
	}

	m2 := new(dns.Msg)
	m2.MsgHdr = m.MsgHdr
	m2.Compress = m.Compress

	if len(m.Question) > 0 {
		m2.Question = make([]dns.Question, len(m.Question))
		copy(m2.Question, m.Question)
	}

	lenExtra := len(m.Extra)
	for _, r := range m.Extra {
		if r.Header().Rrtype == dns.TypeOPT {
			lenExtra--
		}
	}

	s := make([]dns.RR, len(m.Answer)+len(m.Ns)+lenExtra)
	m2.Answer, s = s[:0:len(m.Answer)], s[len(m.Answer):]
	m2.Ns, s = s[:0:len(m.Ns)], s[len(m.Ns):]
	m2.Extra = s[:0:lenExtra]

	for _, r := range m.Answer {
		m2.Answer = append(m2.Answer, dns.Copy(r))
	}
	for _, r := range m.Ns {
		m2.Ns = append(m2.Ns, dns.Copy(r))
	}

	for _, r := range m.Extra {
		if r.Header().Rrtype == dns.TypeOPT {
			continue
		}
		m2.Extra = append(m2.Extra, dns.Copy(r))
	}
	return m2
}

// copyRespForCache keeps the response body separate from the context's EDNS
// handling, but saves the upstream OPT as the final OPT record. On a cache
// hit Context.SetResponse will move it back to UpstreamOpt, allowing wrappers
// such as ecs_handler and forward_edns0opt to reproduce their response-side
// EDNS processing.
func copyRespForCache(m *dns.Msg, upstreamOpt *dns.OPT) *dns.Msg {
	m2 := copyNoOpt(m)
	if upstreamOpt != nil {
		m2.Extra = append(m2.Extra, dns.Copy(upstreamOpt))
	}
	return m2
}

func min[T constraints.Ordered](a, b T) T {
	if a < b {
		return a
	}
	return b
}

// getRespFromCache returns the cached response from cache.
// The ttl of returned msg will be changed properly.
// Returned bool indicates whether this response is hit by lazy cache.
// Note: Caller SHOULD change the msg id because it's not same as query's.
func getRespFromCache(msgKey string, backend *cache.Cache[key, *item], lazyCacheEnabled bool, lazyTtl int) (*dns.Msg, bool) {
	// Lookup cache
	v, _, _ := backend.Get(key(msgKey))

	// Cache hit
	if v != nil {
		now := time.Now()

		// Not expired.
		if now.Before(v.expirationTime) {
			r := v.resp.Copy()
			dnsutils.SubtractTTL(r, uint32(now.Sub(v.storedTime).Seconds()))
			return r, false
		}

		// Msg expired but cache isn't. This is a lazy cache enabled entry.
		// If lazy cache is enabled, return the response.
		if lazyCacheEnabled {
			r := v.resp.Copy()
			dnsutils.SetTTL(r, uint32(lazyTtl))
			return r, true
		}
	}

	// cache miss
	return nil, false
}

// saveRespToCache saves r to cache backend. It returns false if r
// should not be cached and was skipped.
func saveRespToCache(msgKey string, r *dns.Msg, upstreamOpt *dns.OPT, backend *cache.Cache[key, *item], lazyCacheTtl int) bool {
	if r.Truncated != false {
		return false
	}

	var msgTtl time.Duration
	var cacheTtl time.Duration
	switch r.Rcode {
	case dns.RcodeNameError:
		msgTtl = time.Second * 30
		cacheTtl = msgTtl
	case dns.RcodeServerFailure:
		msgTtl = time.Second * 5
		cacheTtl = msgTtl
	case dns.RcodeSuccess:
		minTTL := dnsutils.GetMinimalTTL(r)
		if len(r.Answer) == 0 { // Empty answer. Set ttl between 0~300.
			const maxEmtpyAnswerTtl = 300
			msgTtl = time.Duration(min(minTTL, maxEmtpyAnswerTtl)) * time.Second
			cacheTtl = msgTtl
		} else {
			msgTtl = time.Duration(minTTL) * time.Second
			if lazyCacheTtl > 0 {
				cacheTtl = time.Duration(lazyCacheTtl) * time.Second
			} else {
				cacheTtl = msgTtl
			}
		}
	}
	if msgTtl <= 0 || cacheTtl <= 0 {
		return false
	}

	now := time.Now()
	v := &item{
		resp:           copyRespForCache(r, upstreamOpt),
		storedTime:     now,
		expirationTime: now.Add(msgTtl),
	}
	backend.Store(key(msgKey), v, now.Add(cacheTtl))
	return true
}
