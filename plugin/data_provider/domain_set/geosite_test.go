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

package domain_set

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestLoadGeoSiteData(t *testing.T) {
	data := makeGeoSiteList(
		geoSiteFixture{
			tag: "CN",
			domains: []geoSiteDomain{
				{typ: geoSiteDomainRootDomain, value: "example.cn"},
				{typ: geoSiteDomainFull, value: "only.example.cn"},
				{typ: geoSiteDomainPlain, value: "keyword"},
				{typ: geoSiteDomainRegex, value: "^regex\\.example\\.cn$"},
				{typ: geoSiteDomainRegex, value: "^(?:alpha|beta)\\.example\\.org$"},
			},
		},
		geoSiteFixture{tag: "us", domains: []geoSiteDomain{{typ: geoSiteDomainRootDomain, value: "example.us"}}},
	)

	m := domain.NewDomainMixMatcher()
	stats, err := LoadGeoSiteData(data, []string{"cn"}, m)
	if err != nil {
		t.Fatalf("LoadGeoSiteData() error = %v", err)
	}
	if len(stats) != 1 {
		t.Fatalf("got %d stats, want 1", len(stats))
	}
	wantStats := GeoSiteStats{Tag: "cn", Total: 5, Plain: 1, Regex: 2, RootDomain: 1, Full: 1}
	if stats[0] != wantStats {
		t.Fatalf("stats = %+v, want %+v", stats[0], wantStats)
	}

	for _, name := range []string{"example.cn", "sub.example.cn", "only.example.cn", "keyword-domain.test", "regex.example.cn", "alpha.example.org", "beta.example.org"} {
		if _, ok := m.Match(name); !ok {
			t.Errorf("Match(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"otherexample.cn", "gamma.example.org", "sub.example.us"} {
		if _, ok := m.Match(name); ok {
			t.Errorf("Match(%q) = true, want false", name)
		}
	}
}

func TestLoadGeoSiteDataErrors(t *testing.T) {
	t.Run("missing tag", func(t *testing.T) {
		m := domain.NewDomainMixMatcher()
		_, err := LoadGeoSiteData(makeGeoSiteList(geoSiteFixture{tag: "cn"}), []string{"us"}, m)
		if err == nil || err.Error() != "geosite tags not found: us" {
			t.Fatalf("LoadGeoSiteData() error = %v, want missing-tag error", err)
		}
	})

	t.Run("invalid data", func(t *testing.T) {
		m := domain.NewDomainMixMatcher()
		if _, err := LoadGeoSiteData([]byte{0x0a, 0x80}, []string{"cn"}, m); err == nil {
			t.Fatal("LoadGeoSiteData() error = nil, want error")
		}
	})

	t.Run("empty tags", func(t *testing.T) {
		m := domain.NewDomainMixMatcher()
		if _, err := LoadGeoSiteData(makeGeoSiteList(geoSiteFixture{tag: "cn"}), nil, m); err == nil {
			t.Fatal("LoadGeoSiteData() with nil tags error = nil, want error")
		}
	})

	t.Run("unsupported domain type", func(t *testing.T) {
		m := domain.NewDomainMixMatcher()
		_, err := LoadGeoSiteData(makeGeoSiteList(geoSiteFixture{tag: "cn", domains: []geoSiteDomain{{typ: 99, value: "example.cn"}}}), []string{"cn"}, m)
		if err == nil {
			t.Fatal("LoadGeoSiteData() error = nil, want error")
		}
	})
}

func TestLoadGeoSiteDataIgnoresAttributeField(t *testing.T) {
	var domainMsg []byte
	domainMsg = protowire.AppendTag(domainMsg, domainTypeField, protowire.VarintType)
	domainMsg = protowire.AppendVarint(domainMsg, geoSiteDomainRootDomain)
	domainMsg = protowire.AppendTag(domainMsg, domainValueField, protowire.BytesType)
	domainMsg = protowire.AppendString(domainMsg, "attr.example.cn")
	attr := protowire.AppendString(nil, "cn")
	domainMsg = protowire.AppendTag(domainMsg, 3, protowire.BytesType)
	domainMsg = protowire.AppendBytes(domainMsg, attr)

	var entry []byte
	entry = protowire.AppendTag(entry, geoSiteCountryCodeField, protowire.BytesType)
	entry = protowire.AppendString(entry, "CN")
	entry = protowire.AppendTag(entry, geoSiteDomainField, protowire.BytesType)
	entry = protowire.AppendBytes(entry, domainMsg)

	var data []byte
	data = protowire.AppendTag(data, geoSiteListGeoSiteField, protowire.BytesType)
	data = protowire.AppendBytes(data, entry)

	m := domain.NewDomainMixMatcher()
	if _, err := LoadGeoSiteData(data, []string{"cn"}, m); err != nil {
		t.Fatalf("LoadGeoSiteData() error = %v", err)
	}
	if _, ok := m.Match("sub.attr.example.cn"); !ok {
		t.Fatal("domain with attribute field was not loaded")
	}
}

func TestLoadGeoSiteSourcesErrors(t *testing.T) {
	m := domain.NewDomainMixMatcher()
	if _, err := LoadGeoSiteSources([]GeoSiteSource{{File: "", Tags: []string{"cn"}}}, m); err == nil {
		t.Fatal("LoadGeoSiteSources() accepted an empty file path")
	}
	if _, err := LoadGeoSiteSources([]GeoSiteSource{{File: "dlc.dat", Tags: nil}}, m); err == nil {
		t.Fatal("LoadGeoSiteSources() accepted empty tags")
	}
}

func TestLoadGeoSiteSourcesTrimsAndCleansPath(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "dlc.dat")
	data := makeGeoSiteList(
		geoSiteFixture{tag: "cn", domains: []geoSiteDomain{{typ: geoSiteDomainRootDomain, value: "example.cn"}}},
	)
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	messy := "  " + dir + string(os.PathSeparator) + "." + string(os.PathSeparator) + "dlc.dat  "
	m := domain.NewDomainMixMatcher()
	if _, err := LoadGeoSiteSources([]GeoSiteSource{{File: messy, Tags: []string{"cn"}}}, m); err != nil {
		t.Fatalf("LoadGeoSiteSources() with whitespace/relative path error = %v", err)
	}
	if _, ok := m.Match("sub.example.cn"); !ok {
		t.Fatal("normalized path did not load the selected domain")
	}
}

func TestLoadGeoSiteSourcesReusesSameFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "dlc.dat")
	data := makeGeoSiteList(
		geoSiteFixture{tag: "cn", domains: []geoSiteDomain{{typ: geoSiteDomainRootDomain, value: "example.cn"}}},
		geoSiteFixture{tag: "us", domains: []geoSiteDomain{{typ: geoSiteDomainRootDomain, value: "example.us"}}},
	)
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	m := domain.NewDomainMixMatcher()
	sources := []GeoSiteSource{
		{File: file, Tags: []string{"cn"}},
		{File: file, Tags: []string{"us"}},
	}
	stats, err := LoadGeoSiteSources(sources, m)
	if err != nil {
		t.Fatalf("LoadGeoSiteSources() error = %v", err)
	}
	if len(stats) != 2 || stats[0].Tag != "cn" || stats[1].Tag != "us" {
		t.Fatalf("stats = %+v, want cn and us", stats)
	}
	if _, ok := m.Match("sub.example.cn"); !ok {
		t.Fatal("first tag from reused file did not load")
	}
	if _, ok := m.Match("sub.example.us"); !ok {
		t.Fatal("second tag from reused file did not load")
	}
}

func TestLoadGeoSiteSources(t *testing.T) {
	file := filepath.Join(t.TempDir(), "dlc.dat")
	if err := os.WriteFile(file, makeGeoSiteList(geoSiteFixture{tag: "cn", domains: []geoSiteDomain{{typ: geoSiteDomainRootDomain, value: "example.cn"}}}), 0o600); err != nil {
		t.Fatal(err)
	}

	m := domain.NewDomainMixMatcher()
	if _, err := LoadGeoSiteSources([]GeoSiteSource{{File: file, Tags: []string{"cn"}}}, m); err != nil {
		t.Fatalf("LoadGeoSiteSources() error = %v", err)
	}
	if _, ok := m.Match("sub.example.cn"); !ok {
		t.Fatal("loaded source did not match selected domain")
	}
}

// Benchmarks show how the linear keyword/regexp matchers scale with the number
// of rules a GeoSite tag contributes. Run with:
//
//	go test -bench BenchmarkGeoSiteMatchScaling -benchtime=200ms ./plugin/data_provider/domain_set/
func BenchmarkGeoSiteMatchScaling(b *testing.B) {
	counts := []int{10, 100, 1000}
	for _, n := range counts {
		b.Run(fmt.Sprintf("keyword/n=%d", n), func(b *testing.B) {
			domains := make([]geoSiteDomain, 0, n)
			for i := range n {
				domains = append(domains, geoSiteDomain{typ: geoSiteDomainPlain, value: fmt.Sprintf("kw%04d", i)})
			}
			benchmarkGeoSiteMatch(b, domains)
		})
		b.Run(fmt.Sprintf("regexp/n=%d", n), func(b *testing.B) {
			domains := make([]geoSiteDomain, 0, n)
			for i := range n {
				domains = append(domains, geoSiteDomain{typ: geoSiteDomainRegex, value: fmt.Sprintf("^host%04d\\.example\\.com$", i)})
			}
			benchmarkGeoSiteMatch(b, domains)
		})
	}
}

func benchmarkGeoSiteMatch(b *testing.B, domains []geoSiteDomain) {
	m := domain.NewDomainMixMatcher()
	if _, err := LoadGeoSiteData(makeGeoSiteList(geoSiteFixture{tag: "cn", domains: domains}), []string{"cn"}, m); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		// A miss scans every rule, which is the worst case for a hot path.
		if _, ok := m.Match("www.example.com."); ok {
			b.Fatal("unexpected match")
		}
	}
}

type geoSiteFixture struct {
	tag     string
	domains []geoSiteDomain
}

func makeGeoSiteList(sites ...geoSiteFixture) []byte {
	var list []byte
	for _, site := range sites {
		var entry []byte
		entry = protowire.AppendTag(entry, geoSiteCountryCodeField, protowire.BytesType)
		entry = protowire.AppendString(entry, site.tag)
		for _, d := range site.domains {
			var value []byte
			if d.typ != geoSiteDomainPlain {
				value = protowire.AppendTag(value, domainTypeField, protowire.VarintType)
				value = protowire.AppendVarint(value, d.typ)
			}
			value = protowire.AppendTag(value, domainValueField, protowire.BytesType)
			value = protowire.AppendString(value, d.value)
			entry = protowire.AppendTag(entry, geoSiteDomainField, protowire.BytesType)
			entry = protowire.AppendBytes(entry, value)
		}
		list = protowire.AppendTag(list, geoSiteListGeoSiteField, protowire.BytesType)
		list = protowire.AppendBytes(list, entry)
	}
	return list
}
