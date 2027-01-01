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
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package fallback

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/ecs_handler"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

func TestFallbackPreservesWinningBranchECS(t *testing.T) {
	ecs, err := ecs_handler.NewHandler(ecs_handler.Args{Forward: true})
	if err != nil {
		t.Fatal(err)
	}
	subnet := &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0),
	}
	reply := sequence.ExecutableFunc(func(_ context.Context, qCtx *query_context.Context) error {
		opts := qCtx.QOpt().Option
		if len(opts) != 1 || opts[0].String() != subnet.String() {
			return fmt.Errorf("upstream query ECS = %v, want %v", opts, subnet)
		}
		r := new(dns.Msg).SetReply(qCtx.Q()).SetEdns0(1232, false)
		ack := *subnet
		ack.SourceScope = 24
		r.IsEdns0().Option = []dns.EDNS0{&ack}
		qCtx.SetResponse(r)
		return nil
	})
	withECS := sequence.ExecutableFunc(func(ctx context.Context, qCtx *query_context.Context) error {
		next := sequence.NewChainWalker([]*sequence.ChainNode{{E: reply}}, nil)
		return ecs.Exec(ctx, qCtx, next)
	})
	noResponse := sequence.ExecutableFunc(func(context.Context, *query_context.Context) error { return nil })

	for _, tc := range []struct {
		name               string
		primary, secondary sequence.Executable
	}{
		{"primary", withECS, noResponse},
		{"secondary", noResponse, withECS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fallback{
				logger:               zap.NewNop(),
				primary:              tc.primary,
				secondary:            tc.secondary,
				fastFallbackDuration: time.Hour,
			}
			q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA).SetEdns0(1232, false)
			q.IsEdns0().Option = []dns.EDNS0{subnet}
			qCtx := query_context.NewContext(q)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := f.Exec(ctx, qCtx); err != nil {
				t.Fatal(err)
			}
			if qCtx.R() == nil {
				t.Fatal("fallback did not return a response")
			}
			// 分支里 ecs_handler 插入的 ECS 只属于分支：fallback 不能把它带回
			// 外层查询，否则外层后续的插件会看到一份被改过的 Q()。
			if opts := qCtx.QOpt().Option; len(opts) != 0 {
				t.Errorf("outer query OPT = %v, want no ECS from the winning branch", opts)
			}
			for _, opt := range []struct {
				name string
				rr   *dns.OPT
				want uint8
			}{
				{"client response", qCtx.RespOpt(), 24},
				{"upstream response", qCtx.UpstreamOpt(), 24},
			} {
				want := *subnet
				want.SourceScope = opt.want
				if opt.rr == nil || len(opt.rr.Option) != 1 || opt.rr.Option[0].String() != want.String() {
					t.Errorf("%s OPT = %v, want ECS %s", opt.name, opt.rr, &want)
				}
			}
		})
	}
}

// 分支里插件改写的 Q() 只属于分支；fallback 之后外层查询必须保持原样，
// 否则外层后续的 ecs_handler 会因为「Q 已有 ECS」而跳过。
func TestFallbackDoesNotLeakBranchQueryRewrite(t *testing.T) {
	ecs := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0)}
	primary := sequence.ExecutableFunc(func(_ context.Context, qCtx *query_context.Context) error {
		qCtx.QOpt().Option = append(qCtx.QOpt().Option, ecs)
		qCtx.SetMark(4242)
		qCtx.SetResponse(new(dns.Msg).SetReply(qCtx.Q()))
		return nil
	})
	noResponse := sequence.ExecutableFunc(func(context.Context, *query_context.Context) error { return nil })
	f := &fallback{
		logger:               zap.NewNop(),
		primary:              primary,
		secondary:            noResponse,
		fastFallbackDuration: time.Hour,
	}

	q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	qCtx := query_context.NewContext(q)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.Exec(ctx, qCtx); err != nil {
		t.Fatal(err)
	}
	if qCtx.R() == nil {
		t.Fatal("fallback did not return a response")
	}
	if opts := qCtx.QOpt().Option; len(opts) != 0 {
		t.Fatalf("outer query OPT = %v, want untouched", opts)
	}
	if !qCtx.HasMark(4242) {
		t.Fatal("mark set by the winning branch was lost")
	}
}

// 胜出分支的响应直接移交给外层，回灌不再深拷贝：报文指针必须保持同一个。
func TestFallbackTransfersWinningResponseWithoutCopy(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	qCtx := query_context.NewContext(q)

	var branchResp *dns.Msg
	primary := sequence.ExecutableFunc(func(_ context.Context, qCtx *query_context.Context) error {
		branchResp = new(dns.Msg).SetReply(qCtx.Q())
		qCtx.SetResponse(branchResp)
		return nil
	})
	noResponse := sequence.ExecutableFunc(func(context.Context, *query_context.Context) error { return nil })
	f := &fallback{
		logger:               zap.NewNop(),
		primary:              primary,
		secondary:            noResponse,
		fastFallbackDuration: time.Hour,
	}

	if err := f.Exec(context.Background(), qCtx); err != nil {
		t.Fatal(err)
	}
	if branchResp == nil {
		t.Fatal("test setup: branch did not create a response")
	}
	if qCtx.R() != branchResp {
		t.Fatalf("outer response %p, want the winning branch's response %p without a copy", qCtx.R(), branchResp)
	}
}
