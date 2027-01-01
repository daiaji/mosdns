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

package query_context

import (
	"testing"

	"github.com/miekg/dns"
)

func TestCopyResponseToOverwritesStaleResponse(t *testing.T) {
	// src has neither a response nor a client OPT, so its respOpt is nil.
	src := NewContext(new(dns.Msg).SetQuestion("example.com.", dns.TypeA))

	// dst starts with a response and a respOpt (client sent EDNS0).
	dstQuery := new(dns.Msg).SetQuestion("example.com.", dns.TypeA).SetEdns0(1232, false)
	dst := NewContext(dstQuery)
	dst.SetResponse(new(dns.Msg).SetReply(dstQuery))
	if dst.R() == nil || dst.RespOpt() == nil {
		t.Fatal("test setup: dst should have a response and a respOpt")
	}

	src.CopyResponseTo(dst)

	if dst.R() != nil {
		t.Fatalf("dst.R() = %v, want nil after copying an empty response", dst.R())
	}
	if dst.RespOpt() != nil {
		t.Fatalf("dst.RespOpt() = %v, want nil after copying a nil respOpt", dst.RespOpt())
	}
	if dst.upstreamOpt != nil {
		t.Fatalf("dst.UpstreamOpt() = %v, want nil", dst.UpstreamOpt())
	}

	// The untouched side of dst must survive.
	if len(dst.Q().Question) != 1 || dst.Q().Question[0].Name != "example.com." {
		t.Fatalf("dst query was modified: %v", dst.Q().Question)
	}
}

func TestMoveResponseToTransfersWithoutCopying(t *testing.T) {
	srcQuery := new(dns.Msg).SetQuestion("example.com.", dns.TypeA).SetEdns0(1232, true)
	src := NewContext(srcQuery)
	src.SetResponse(new(dns.Msg).SetReply(srcQuery))
	src.SetMark(7)
	src.StoreValue(1, "v")

	dst := NewContext(new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
	src.MoveResponseTo(dst)

	if dst.R() != src.R() {
		t.Fatal("MoveResponseTo copied the response instead of transferring it")
	}
	if dst.RespOpt() != src.RespOpt() {
		t.Fatal("MoveResponseTo copied respOpt instead of transferring it")
	}
	if !dst.HasMark(7) {
		t.Fatal("mark was not transferred")
	}
	if v, ok := dst.GetValue(1); !ok || v != "v" {
		t.Fatalf("stored value = %v (ok=%v), want v", v, ok)
	}
}
