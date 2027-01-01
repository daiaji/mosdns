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
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/miekg/dns"
	"golang.org/x/exp/constraints"
)

type key string

var seed = maphash.MakeSeed()

// cacheKeyVersion is part of every key. Bump it whenever the key layout or
// the meaning of its parts changes so stale entries cannot collide.
const cacheKeyVersion = 6

// clientOptKeyTTLMask keeps only the EDNS version and the DO bit of the client
// OPT. The extended RCODE and the Z bits are not part of the query's meaning.
const clientOptKeyTTLMask = 0x00FF8000

// keyPackBufSize 是打包 key 用的暂存缓冲大小。报文或 client OPT 大于它时
// 会退化为一次显式分配，结果不变。
const keyPackBufSize = 1024

// maxKeyOptRRSize 是一条 OPT RR 的最大线长：11 字节固定头（根名 1、类型 2、
// UDP 长度 2、TTL 4、RDLENGTH 2）加 65535 字节选项数据。
const maxKeyOptRRSize = 11 + dns.MaxMsgSize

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

// hasOptionCode reports whether opt carries an option with the given code.
func hasOptionCode(opt *dns.OPT, code uint16) bool {
	if opt == nil {
		return false
	}
	for _, o := range opt.Option {
		if o.Option() == code {
			return true
		}
	}
	return false
}

// skipKeyOpt reports whether o must be left out of the cache key material.
// Volatile options never take part. A client option whose code already exists
// in the effective query OPT is dropped too: the effective query decides the
// upstream answer, so keeping both would split one cache entry per client
// value for data that never reaches the upstream (ecs_handler with send: true
// or forward_edns0opt already wrote the effective option into Q()).
func skipKeyOpt(o dns.EDNS0, representedBy *dns.OPT) bool {
	code := o.Option()
	if isVolatileClientOpt(code) {
		return true
	}
	return representedBy != nil && hasOptionCode(representedBy, code)
}

// packEDNS0Option returns the wire form of one EDNS0 option. Packing the
// option inside a temporary DNS message is lossless for every EDNS0
// implementation supported by miekg/dns, unlike an option's String method.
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

// normalizeOptHdr drops the OPT header fields that carry no query meaning: the
// advertised UDP payload size (truncation happens per client after the cache,
// see server_handler.EntryHandler) and the extended RCODE / Z bits.
func normalizeOptHdr(hdr dns.RR_Header) dns.RR_Header {
	hdr.Class = 0
	hdr.Ttl &= clientOptKeyTTLMask
	return hdr
}

// normalizedOpts returns the options that take part in the cache key, in a
// canonical order. representedBy is the OPT of the effective query, or nil:
// options whose code already appears there are dropped, see skipKeyOpt.
//
// The input is never modified. When it is already canonical the input slice is
// returned as-is, so the common case allocates nothing.
func normalizedOpts(options []dns.EDNS0, representedBy *dns.OPT) []dns.EDNS0 {
	canonical := true
	for i, o := range options {
		if skipKeyOpt(o, representedBy) || (i > 0 && options[i-1].Option() >= o.Option()) {
			canonical = false
			break
		}
	}
	if canonical {
		return options
	}

	filtered := make([]dns.EDNS0, 0, len(options))
	for _, o := range options {
		if skipKeyOpt(o, representedBy) {
			continue
		}
		filtered = append(filtered, o)
	}
	// EDNS option order carries no meaning; normalize it so [ECS, NSID] and
	// [NSID, ECS] share one cache entry.
	sort.SliceStable(filtered, func(i, j int) bool {
		return filtered[i].Option() < filtered[j].Option()
	})
	// Multiple options may share one code (for example EDNS0_LOCAL). Order
	// between them is also meaningless, so sort equal-code groups by wire bytes.
	for i := 0; i < len(filtered); {
		j := i + 1
		for j < len(filtered) && filtered[j].Option() == filtered[i].Option() {
			j++
		}
		if j-i > 1 {
			type keyedOption struct {
				opt  dns.EDNS0
				wire []byte
			}
			group := make([]keyedOption, j-i)
			for k, o := range filtered[i:j] {
				group[k] = keyedOption{opt: o, wire: packEDNS0Option(o)}
			}
			sort.SliceStable(group, func(a, b int) bool {
				return bytes.Compare(group[a].wire, group[b].wire) < 0
			})
			for k := range group {
				filtered[i+k] = group[k].opt
			}
		}
		i = j
	}
	return filtered
}

// keyView is the scratch state of one getMsgKey call. Everything that needs a
// stable address lives in this single allocation, so building a key costs one
// allocation no matter how many parts are normalized.
type keyView struct {
	msg       dns.Msg
	queryOpt  dns.OPT
	clientOpt dns.OPT
	question  [1]dns.Question
	extra     [4]dns.RR
}

// extraSlice returns a slice for n additional records, reusing the view's
// backing array when it is big enough.
func (v *keyView) extraSlice(n int) []dns.RR {
	if n <= len(v.extra) {
		return v.extra[:n]
	}
	return make([]dns.RR, n)
}

// packClientOptKey writes the key material of the client's OPT RR into scratch
// and returns it, or nil if the client did not send one. queryOpt is the OPT of
// the effective query; keyOpt is scratch owned by the caller.
//
// Only fields that can affect the answer are kept: the DO bit and the EDNS
// version (see clientOptKeyTTLMask) plus the options that are neither volatile
// nor already present in queryOpt (see skipKeyOpt).
//
// dns.PackRR is used instead of packing a temporary dns.Msg: a message pack
// calls OPT.len(), which packs every EDNS0 option a second time just to size
// the buffer.
func packClientOptKey(opt *dns.OPT, queryOpt *dns.OPT, keyOpt *dns.OPT, scratch []byte) ([]byte, error) {
	if opt == nil {
		return nil, nil
	}

	keyOpt.Hdr = normalizeOptHdr(opt.Hdr)
	keyOpt.Option = normalizedOpts(opt.Option, queryOpt)
	end, err := dns.PackRR(keyOpt, scratch, 0, nil, false)
	if err != nil {
		// The options do not fit the pooled buffer. Sizing the buffer for the
		// largest possible OPT record is rare enough to just allocate.
		big := make([]byte, maxKeyOptRRSize)
		end, err = dns.PackRR(keyOpt, big, 0, nil, false)
		if err != nil {
			return nil, err
		}
		return big[:end], nil
	}
	return scratch[:end], nil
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
// original client OPT, so a client ECS that the effective query does not
// carry still separates cache entries.
func getMsgKey(qCtx *query_context.Context) string {
	q := qCtx.Q()
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		return ""
	}

	// view.msg 是 q 的只读视图：共享 q 的切片，只把需要归一化的两块
	// （QNAME 和 OPT）换成 view 里的临时副本。q 本身不会被改动。
	view := new(keyView)
	view.question[0] = q.Question[0]
	// QNAME comparison is case-insensitive (ASCII only per RFC 1035/4343);
	// normalize the view so 0x20-randomized queries still hit the cache.
	view.question[0].Name = toLowerASCII(view.question[0].Name)

	queryOpt := q.IsEdns0()
	extra := q.Extra
	if queryOpt != nil {
		view.queryOpt.Hdr = normalizeOptHdr(queryOpt.Hdr)
		view.queryOpt.Option = normalizedOpts(queryOpt.Option, nil)
		extra = view.extraSlice(len(q.Extra))
		copy(extra, q.Extra)
		for i, r := range extra {
			if r == queryOpt {
				extra[i] = &view.queryOpt
				break
			}
		}
	}

	view.msg = dns.Msg{
		MsgHdr:   q.MsgHdr,
		Question: view.question[:],
		Answer:   q.Answer,
		Ns:       q.Ns,
		Extra:    extra,
	}
	view.msg.Id = 0
	view.msg.Compress = false

	packBuf := pool.GetBuf(keyPackBufSize)
	defer pool.ReleaseBuf(packBuf)
	queryWire, err := view.msg.PackBuffer(*packBuf)
	if err != nil {
		return ""
	}

	clientBuf := pool.GetBuf(keyPackBufSize)
	defer pool.ReleaseBuf(clientBuf)
	clientOptWire, err := packClientOptKey(qCtx.ClientOpt(), queryOpt, &view.clientOpt, *clientBuf)
	if err != nil {
		return ""
	}

	// Length-prefixing makes the two wire messages unambiguous. The key bytes
	// are written once and never touched again, so the returned string can
	// share them.
	keyBuf := make([]byte, 1+4+len(queryWire)+4+len(clientOptWire))
	keyBuf[0] = cacheKeyVersion
	binary.BigEndian.PutUint32(keyBuf[1:], uint32(len(queryWire)))
	offset := 5
	offset += copy(keyBuf[offset:], queryWire)
	binary.BigEndian.PutUint32(keyBuf[offset:], uint32(len(clientOptWire)))
	offset += 4
	copy(keyBuf[offset:], clientOptWire)
	return utils.BytesToStringUnsafe(keyBuf)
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

// stripVolatileOpts removes the options that cannot be reused across queries
// or clients from opt, in place. The slice elements are not modified.
func stripVolatileOpts(opt *dns.OPT) {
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
	opt.Option = options
}

// copyRespForCache keeps the response body separate from the context's EDNS
// handling, but saves the upstream OPT as the final OPT record. On a cache
// hit Context.SetResponse will move it back to UpstreamOpt, allowing wrappers
// such as ecs_handler and forward_edns0opt to reproduce their response-side
// EDNS processing.
//
// Options that belong to one client or one connection (RFC 7873 server
// cookie, RFC 8467 padding, TCP keepalive) are stripped first: a cached entry
// is served to every client, so replaying them would hand a client a value
// generated for another one. The caller's upstreamOpt is not modified.
func copyRespForCache(m *dns.Msg, upstreamOpt *dns.OPT) *dns.Msg {
	m2 := copyNoOpt(m)
	if upstreamOpt != nil {
		keyOpt := dns.Copy(upstreamOpt).(*dns.OPT)
		stripVolatileOpts(keyOpt)
		m2.Extra = append(m2.Extra, keyOpt)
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
