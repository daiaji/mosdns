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
	"context"
	"net"
	"reflect"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"strconv"
	"testing"
	"time"
)

func Test_cachePlugin_Dump(t *testing.T) {
	c := NewCache(&Args{Size: 16 * dumpBlockSize}, Opts{}) // Big enough to create dump fragments.

	resp := new(dns.Msg)
	resp.SetQuestion("test.", dns.TypeA)

	now := time.Now()
	hourLater := now.Add(time.Hour)
	v := &item{
		resp:           resp,
		storedTime:     now,
		expirationTime: hourLater,
	}

	// Fill the cache
	for i := 0; i < 32*dumpBlockSize; i++ {
		c.backend.Store(key(strconv.Itoa(i)), v, hourLater)
	}

	buf := new(bytes.Buffer)
	enw, err := c.writeDump(buf)
	if err != nil {
		t.Fatal(err)
	}
	enr, err := c.readDump(buf)
	if err != nil {
		t.Fatal(err)
	}

	if enw != enr {
		t.Fatalf("read err, wrote %d entries, read %d", enw, enr)
	}
}

func TestGetMsgKey_EDNS(t *testing.T) {
	newContext := func(do bool, ecsIP string) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		q.SetEdns0(1232, do)
		if ecsIP != "" {
			q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_SUBNET{
				Code:          dns.EDNS0SUBNET,
				Family:        1,
				SourceNetmask: 24,
				Address:       net.ParseIP(ecsIP).To4(),
			})
		}
		return query_context.NewContext(q)
	}

	plain := newContext(false, "")
	withDO := newContext(true, "")
	withECS1 := newContext(false, "192.0.2.1")
	withECS2 := newContext(false, "192.0.3.1")

	// NewContext replaces the working OPT, so this specifically protects
	// against losing the client's DO bit and ECS before downstream EDNS
	// handlers have run.
	if plain.Q().IsEdns0().Do() || withDO.Q().IsEdns0().Do() {
		t.Fatal("working query unexpectedly retained the client DO bit")
	}

	keys := map[string]struct{}{
		getMsgKey(plain):    {},
		getMsgKey(withDO):   {},
		getMsgKey(withECS1): {},
		getMsgKey(withECS2): {},
	}
	if len(keys) != 4 {
		t.Fatal("different EDNS queries must not share a cache key")
	}
}

func TestGetMsgKey_EffectiveQueryEDNS(t *testing.T) {
	newContext := func(ecsIP string) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		ctx := query_context.NewContext(q)
		ctx.QOpt().Option = append(ctx.QOpt().Option, &dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 24,
			Address:       net.ParseIP(ecsIP).To4(),
		})
		return ctx
	}

	if getMsgKey(newContext("198.51.100.1")) == getMsgKey(newContext("198.51.101.1")) {
		t.Fatal("ECS inserted before cache must be part of the cache key")
	}
}

func TestGetMsgKey_IgnoresVolatileClientOpt(t *testing.T) {
	newContext := func(size uint16, do bool, options ...dns.EDNS0) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		q.SetEdns0(size, do)
		q.IsEdns0().Option = append(q.IsEdns0().Option, options...)
		return query_context.NewContext(q)
	}
	padding := func(b byte) dns.EDNS0 {
		return &dns.EDNS0_PADDING{Padding: []byte{b, b, b, b}}
	}
	cookie := func(hex string) dns.EDNS0 {
		return &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex}
	}

	base := getMsgKey(newContext(1232, false))
	if len(base) == 0 {
		t.Fatal("an EDNS query must be cacheable")
	}

	// RFC 8467 padding is random per query and never changes the answer.
	for _, opt := range []dns.EDNS0{padding(0x01), padding(0xff)} {
		if got := getMsgKey(newContext(1232, false, opt)); got != base {
			t.Fatal("EDNS0 padding must not be part of the cache key")
		}
	}
	// A client cookie is tied to one client and is not part of the answer.
	for _, c := range []string{"0102030405060708", "1112131415161718"} {
		if got := getMsgKey(newContext(1232, false, cookie(c))); got != base {
			t.Fatal("EDNS0 cookie must not be part of the cache key")
		}
	}
	// TCP keepalive only describes the connection, not the DNS answer.
	for _, timeout := range []uint16{10, 20} {
		keepalive := &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE, Timeout: timeout}
		if got := getMsgKey(newContext(1232, false, keepalive)); got != base {
			t.Fatal("EDNS0 TCP keepalive must not be part of the cache key")
		}
	}
	// The advertised UDP payload size only controls per-client truncation,
	// which happens after the cache.
	for _, size := range []uint16{512, 4096} {
		if got := getMsgKey(newContext(size, false)); got != base {
			t.Fatalf("UDP payload size %d must not be part of the cache key", size)
		}
	}

	// Semantic fields still separate entries.
	if getMsgKey(newContext(1232, true)) == base {
		t.Fatal("the client DO bit must be part of the cache key")
	}
	if getMsgKey(newContext(1232, false, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("192.0.2.1").To4(),
	})) == base {
		t.Fatal("a semantic EDNS option must be part of the cache key")
	}

	// A client without EDNS is still distinguishable from one that sent an OPT.
	noOpt := new(dns.Msg)
	noOpt.SetQuestion("example.com.", dns.TypeA)
	if getMsgKey(query_context.NewContext(noOpt)) == base {
		t.Fatal("a client without EDNS must not share a key with an EDNS client")
	}
}

// TestDumpPreservesStoredTime guards against restoring entries with a 1970
// stored time, which made SubtractTTL overflow and served every restored
// record with a TTL of 1.
func TestDumpPreservesStoredTime(t *testing.T) {
	src := NewCache(&Args{Size: 16}, Opts{})
	resp := new(dns.Msg)
	resp.SetQuestion("example.com.", dns.TypeA)
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("192.0.2.1").To4(),
	})
	const msgKey = "dump-key"
	if !saveRespToCache(msgKey, resp, nil, src.backend, 0) {
		t.Fatal("response was not cached")
	}

	var buf bytes.Buffer
	if _, err := src.writeDump(&buf); err != nil {
		t.Fatalf("writeDump: %v", err)
	}

	dst := NewCache(&Args{Size: 16}, Opts{})
	if _, err := dst.readDump(&buf); err != nil {
		t.Fatalf("readDump: %v", err)
	}

	stored, _, _ := dst.backend.Get(key(msgKey))
	if stored == nil {
		t.Fatal("entry was not restored")
	}
	if age := time.Since(stored.storedTime); age < 0 || age > 2*time.Second {
		t.Fatalf("restored storedTime is %v old, want ~0 (a 1970 value means MsgStoredTime was not dumped)", age)
	}

	got, lazy := getRespFromCache(msgKey, dst.backend, false, 0)
	if lazy || got == nil {
		t.Fatal("restored response was not returned")
	}
	if ttl := got.Answer[0].Header().Ttl; ttl < 298 || ttl > 300 {
		t.Fatalf("restored TTL = %d, want ~300 (stored time must not overflow SubtractTTL)", ttl)
	}
}

func TestCachedResponseRestoresUpstreamOPT(t *testing.T) {
	backend := NewCache(&Args{Size: 16}, Opts{}).backend
	resp := new(dns.Msg)
	resp.SetQuestion("example.com.", dns.TypeA)
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("192.0.2.1").To4(),
	})
	upstreamOpt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	upstreamOpt.SetDo()
	upstreamOpt.SetVersion(1)
	upstreamOpt.Option = append(upstreamOpt.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "cached"})

	if !saveRespToCache("test", resp, upstreamOpt, backend, 0) {
		t.Fatal("response was not cached")
	}
	stored, _, _ := backend.Get(key("test"))
	if stored == nil {
		t.Fatal("cached entry was not stored")
	}
	stored.storedTime = time.Now().Add(-2 * time.Second)
	got, lazy := getRespFromCache("test", backend, false, 0)
	if lazy || got == nil {
		t.Fatal("cached response was not returned")
	}
	gotOpt := got.IsEdns0()
	if gotOpt == nil || !gotOpt.Do() || gotOpt.Version() != 1 || !reflect.DeepEqual(gotOpt.Option, upstreamOpt.Option) {
		t.Fatalf("cached upstream OPT = %#v, want DO=true version=1 options=%#v", gotOpt, upstreamOpt.Option)
	}
	if ttl := got.Answer[0].Header().Ttl; ttl < 57 || ttl > 58 {
		t.Fatalf("cached answer TTL = %d, want ~58 after 2s", ttl)
	}

	ctx := query_context.NewContext(new(dns.Msg))
	ctx.SetResponse(got)
	if gotOpt := ctx.UpstreamOpt(); gotOpt == nil || !gotOpt.Do() || gotOpt.Version() != 1 || !reflect.DeepEqual(gotOpt.Option, upstreamOpt.Option) {
		t.Fatalf("restored upstream OPT = %#v, want DO=true version=1 options=%#v", gotOpt, upstreamOpt.Option)
	}
}

// A cached entry is served to every client: options that belong to one client
// or one connection must not come back from it.
func TestCachedResponseDropsPerClientEDNSOptions(t *testing.T) {
	backend := NewCache(&Args{Size: 16}, Opts{}).backend
	resp := new(dns.Msg)
	resp.SetQuestion("example.com.", dns.TypeA)
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("192.0.2.1").To4(),
	})
	ecs := &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("192.0.2.1").To4(),
	}
	upstreamOpt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	upstreamOpt.Option = append(upstreamOpt.Option,
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"},
		ecs,
		&dns.EDNS0_PADDING{Padding: []byte{1, 2, 3, 4}},
	)

	if !saveRespToCache("test", resp, upstreamOpt, backend, 0) {
		t.Fatal("response was not cached")
	}
	got, lazy := getRespFromCache("test", backend, false, 0)
	if lazy || got == nil {
		t.Fatal("cached response was not returned")
	}
	gotOpt := got.IsEdns0()
	if gotOpt == nil {
		t.Fatal("cached upstream OPT was not restored")
	}
	if len(gotOpt.Option) != 1 || gotOpt.Option[0].Option() != dns.EDNS0SUBNET {
		t.Fatalf("cached OPT options = %#v, want only the ECS option", gotOpt.Option)
	}
	if !reflect.DeepEqual(gotOpt.Option[0], ecs) {
		t.Fatalf("cached ECS = %#v, want %#v", gotOpt.Option[0], ecs)
	}
	if len(upstreamOpt.Option) != 3 {
		t.Fatalf("saved upstreamOpt was mutated: %#v", upstreamOpt.Option)
	}
}

// ecs_handler with send: true writes the effective ECS into Q() and never
// forwards the client's own one. Clients that send a different ECS of their
// own must still share the cache entry of their effective query.
func TestGetMsgKeyIgnoresClientOptAlreadyInQueryOpt(t *testing.T) {
	newContext := func(clientIP, effectiveIP string) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 24,
			Address:       net.ParseIP(clientIP).To4(),
		})
		ctx := query_context.NewContext(q)
		ctx.QOpt().Option = append(ctx.QOpt().Option, &dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 24,
			Address:       net.ParseIP(effectiveIP).To4(),
		})
		return ctx
	}

	a := getMsgKey(newContext("192.0.2.1", "198.51.100.1"))
	b := getMsgKey(newContext("203.0.113.1", "198.51.100.1"))
	if a == "" || b == "" {
		t.Fatalf("queries must be cacheable, got %q and %q", a, b)
	}
	if a != b {
		t.Fatal("a client ECS already represented by the effective query must not split cache entries")
	}
	if c := getMsgKey(newContext("192.0.2.1", "198.51.101.1")); c == a {
		t.Fatal("a different effective ECS must not share a cache entry")
	}
}

func TestCacheHitRestoresCurrentQuestionCase(t *testing.T) {
	c := NewCache(&Args{Size: 16}, Opts{})
	defer c.Close()

	newCtx := func(name string) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		return query_context.NewContext(q)
	}
	first := newCtx("ExAmPle.CoM.")
	resp := new(dns.Msg)
	resp.SetReply(first.Q())
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "ExAmPle.CoM.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("192.0.2.1").To4(),
	})
	if !saveRespToCache(getMsgKey(first), resp, nil, c.backend, 0) {
		t.Fatal("failed to seed cache")
	}

	second := newCtx("example.com.")
	walker := sequence.NewChainWalker(nil, nil)
	if err := c.Exec(context.Background(), second, walker); err != nil {
		t.Fatalf("cache Exec: %v", err)
	}
	got := second.R()
	if got == nil {
		t.Fatal("cache hit returned no response")
	}
	if len(got.Question) != 1 || got.Question[0].Name != second.Q().Question[0].Name {
		t.Fatalf("response question = %v, want %q", got.Question, second.Q().Question[0].Name)
	}
}

func TestGetMsgKeyNormalizesQNameCase(t *testing.T) {
	newContext := func(name string) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		return query_context.NewContext(q)
	}
	lower := getMsgKey(newContext("example.com."))
	upper := getMsgKey(newContext("ExAmPlE.CoM."))
	if lower == "" || upper == "" {
		t.Fatal("valid queries must be cacheable")
	}
	if lower != upper {
		t.Fatal("QNAME case must not change the cache key")
	}
}

func TestGetMsgKeyDistinguishesQtypeHighByte(t *testing.T) {
	key := func(qtype uint16) string {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", qtype)
		k := getMsgKey(query_context.NewContext(q))
		if k == "" {
			t.Fatalf("qtype %d query must be cacheable", qtype)
		}
		return k
	}
	if key(dns.TypeA) == key(dns.TypeCAA) {
		t.Fatal("qtype A (1) and CAA (257) must not share a cache key")
	}
	for low := 1; low < 256; low++ {
		if key(uint16(low)) == key(uint16(low+256)) {
			t.Fatalf("qtype %d and %d share a cache key", low, low+256)
		}
	}
}

func TestToLowerASCIIOnlyLowercasesASCII(t *testing.T) {
	if got := toLowerASCII("Example.COM."); got != "example.com." {
		t.Fatalf("toLowerASCII(Example.COM.) = %q", got)
	}
	if got := toLowerASCII("ÄBC.Example."); got != "Äbc.example." {
		t.Fatalf("toLowerASCII(ÄBC.Example.) = %q", got)
	}
}

func TestGetMsgKeyNormalizesEffectiveQueryUDPAndTTL(t *testing.T) {
	newContext := func() *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		return query_context.NewContext(q)
	}
	baseKey := getMsgKey(newContext())
	if baseKey == "" {
		t.Fatal("a plain query must be cacheable")
	}
	tweaked := newContext()
	tweaked.QOpt().SetUDPSize(4096)
	tweaked.QOpt().Hdr.Ttl |= 0x00000010
	if got := getMsgKey(tweaked); got != baseKey {
		t.Fatal("effective query OPT UDP size and non-semantic TTL bits must not change the cache key")
	}
}

func TestGetMsgKeySameCodeOptionOrderIndependent(t *testing.T) {
	a := &dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART, Data: []byte{1}}
	b := &dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART, Data: []byte{2}}

	newEffective := func(options ...dns.EDNS0) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		ctx := query_context.NewContext(q)
		ctx.QOpt().Option = append(ctx.QOpt().Option, options...)
		return ctx
	}
	if x, y := getMsgKey(newEffective(a, b)), getMsgKey(newEffective(b, a)); x == "" || x != y {
		t.Fatalf("effective query OPT same-code order changed the key: %q != %q", x, y)
	}

	newClient := func(options ...dns.EDNS0) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = append(q.IsEdns0().Option, options...)
		return query_context.NewContext(q)
	}
	if x, y := getMsgKey(newClient(a, b)), getMsgKey(newClient(b, a)); x == "" || x != y {
		t.Fatalf("client OPT same-code order changed the key: %q != %q", x, y)
	}
}

func TestGetMsgKeyNormalizesEffectiveQueryOpt(t *testing.T) {
	newContext := func(options ...dns.EDNS0) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		ctx := query_context.NewContext(q)
		ctx.QOpt().Option = append(ctx.QOpt().Option, options...)
		return ctx
	}
	base := getMsgKey(newContext())
	if base == "" {
		t.Fatal("a query without options must be cacheable")
	}
	padding := &dns.EDNS0_PADDING{Padding: []byte{1, 2, 3, 4}}
	if got := getMsgKey(newContext(padding)); got != base {
		t.Fatal("volatile option on the effective query OPT must not change the cache key")
	}
	ecs := &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("192.0.2.1").To4(),
	}
	nsid := &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6162"}
	a := getMsgKey(newContext(ecs, nsid))
	b := getMsgKey(newContext(nsid, ecs))
	if a == "" || b == "" {
		t.Fatal("valid effective-query EDNS must be cacheable")
	}
	if a != b {
		t.Fatal("effective query OPT option order must not change the cache key")
	}
}

func TestGetMsgKeyClientOptionOrderIndependent(t *testing.T) {
	newContext := func(options ...dns.EDNS0) *query_context.Context {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = append(q.IsEdns0().Option, options...)
		return query_context.NewContext(q)
	}
	ecs := &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("192.0.2.1").To4(),
	}
	nsid := &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6162"}
	a := getMsgKey(newContext(ecs, nsid))
	b := getMsgKey(newContext(nsid, ecs))
	if a == "" || b == "" {
		t.Fatal("valid EDNS queries must be cacheable")
	}
	if a != b {
		t.Fatal("client EDNS option order must not change the cache key")
	}
}

// BenchmarkGetMsgKey records the cost of building a cache key from the
// effective query. The key packs the whole query wire plus the client OPT, so
// it allocates per lookup; this benchmark makes that cost visible.
func BenchmarkGetMsgKey(b *testing.B) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.SetEdns0(1232, true)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("192.0.2.1").To4(),
	})
	qCtx := query_context.NewContext(q)

	b.ReportAllocs()
	for b.Loop() {
		if getMsgKey(qCtx) == "" {
			b.Fatal("query must be cacheable")
		}
	}
}
