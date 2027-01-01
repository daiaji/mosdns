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

package fastforward

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func newTestCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newTestCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, cn string, client bool) ([]byte, []byte, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extKeyUsage := x509.ExtKeyUsageServerAuth
	if client {
		extKeyUsage = x509.ExtKeyUsageClientAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{extKeyUsage},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	if !client {
		tmpl.DNSNames = []string{"localhost"}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	k, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM, k
}

func dohTestHandler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var wire []byte
		var err error
		switch r.Method {
		case http.MethodGet:
			wire, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		case http.MethodPost:
			wire, err = io.ReadAll(r.Body)
		default:
			http.Error(w, "bad method", http.StatusMethodNotAllowed)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(q)
		packed, err := resp.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	})
}

func TestUpstreamTLSClientCertificate(t *testing.T) {
	ca, caKey, caPEM := newTestCA(t, "mosdns-test-ca")
	_, _, serverCert := newTestCert(t, ca, caKey, 2, "server", false)
	clientCertPEM, clientKeyPEM, _ := newTestCert(t, ca, caKey, 3, "client", true)

	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caFile := write("ca.crt", caPEM)
	clientCertFile := write("client.crt", clientCertPEM)
	clientKeyFile := write("client.key", clientKeyPEM)

	pool := x509.NewCertPool()
	pool.AddCert(ca)

	ts := httptest.NewUnstartedServer(dohTestHandler(t))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	ts.StartTLS()
	defer ts.Close()

	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{
		Addr:          ts.URL,
		Method:        "post",
		TLSCA:         caFile,
		TLSClientCert: clientCertFile,
		TLSClientKey:  clientKeyFile,
	}}}, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	respWire, err := f.us[0].u.ExchangeContext(ctx, wire)
	if err != nil {
		t.Fatalf("mTLS DoH query failed: %v", err)
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(*respWire); err != nil {
		t.Fatal(err)
	}
	if !resp.Response {
		t.Fatal("response bit is not set")
	}
}

func TestUpstreamTLSClientCertificateMissing(t *testing.T) {
	ca, caKey, caPEM := newTestCA(t, "mosdns-missing-cert-ca")
	_, _, serverCert := newTestCert(t, ca, caKey, 2, "server", false)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	ts := httptest.NewUnstartedServer(dohTestHandler(t))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	ts.StartTLS()
	defer ts.Close()

	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{
		Addr:   ts.URL,
		Method: "post",
		TLSCA:  caFile,
	}}}, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = f.us[0].u.ExchangeContext(ctx, wire)
	if err == nil {
		t.Fatal("mTLS query without client certificate unexpectedly succeeded")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "tls") {
		t.Fatalf("missing client certificate error = %v, want a TLS handshake error", err)
	}
}

func TestUpstreamTLSClientKeyRequiresCert(t *testing.T) {
	_, err := NewForward(&Args{Upstreams: []UpstreamConfig{{
		Addr:         "https://127.0.0.1:1/dns-query",
		Method:       "post",
		TLSClientKey: "client.key",
	}}}, Opts{})
	if err == nil {
		t.Fatal("tls_client_key without tls_client_cert was accepted")
	}
}

func TestUpstreamTLSRejectsNonTLSUpstream(t *testing.T) {
	_, err := NewForward(&Args{Upstreams: []UpstreamConfig{{
		Addr:  "udp://127.0.0.1:53",
		TLSCA: "ca.crt",
	}}}, Opts{})
	if err == nil {
		t.Fatal("TLS options on UDP upstream were accepted")
	}
}

func TestUpstreamTLSClientCertificateUntrustedServer(t *testing.T) {
	ca, caKey, _ := newTestCA(t, "mosdns-server-ca")
	_, _, serverCert := newTestCert(t, ca, caKey, 2, "server", false)
	_, _, otherCAPEM := newTestCA(t, "mosdns-other-ca")
	otherCAFile := filepath.Join(t.TempDir(), "other-ca.crt")
	if err := os.WriteFile(otherCAFile, otherCAPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	ts := httptest.NewUnstartedServer(dohTestHandler(t))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	ts.StartTLS()
	defer ts.Close()

	clientCertPEM, clientKeyPEM, _ := newTestCert(t, ca, caKey, 3, "client", true)
	dir := t.TempDir()
	clientCertFile := filepath.Join(dir, "client.crt")
	clientKeyFile := filepath.Join(dir, "client.key")
	if err := os.WriteFile(clientCertFile, clientCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientKeyFile, clientKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{
		Addr:          ts.URL,
		Method:        "post",
		TLSCA:         otherCAFile,
		TLSClientCert: clientCertFile,
		TLSClientKey:  clientKeyFile,
	}}}, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = f.us[0].u.ExchangeContext(ctx, wire)
	if err == nil {
		t.Fatal("query with untrusted server CA unexpectedly succeeded")
	}
	if !strings.Contains(err.Error(), "x509") {
		t.Fatalf("untrusted server CA error = %v, want an x509 verification error", err)
	}
}

func TestUpstreamTLSClientCertRequiresKey(t *testing.T) {
	_, err := NewForward(&Args{Upstreams: []UpstreamConfig{{
		Addr:          "https://127.0.0.1:1/dns-query",
		Method:        "post",
		TLSClientCert: "client.crt",
	}}}, Opts{})
	if err == nil {
		t.Fatal("tls_client_cert without tls_client_key was accepted")
	}
}

func TestUpstreamTLSModeSchemes(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"tls://127.0.0.1:853", true},
		{"https://127.0.0.1/dns-query", true},
		{"quic://127.0.0.1:853", true},
		{"doq://127.0.0.1:853", true},
		{"h3://127.0.0.1/dns-query", true},
		{"tls+pipeline://127.0.0.1:853", true},
		{"udp://127.0.0.1:53", false},
		{"tcp://127.0.0.1:53", false},
		{"127.0.0.1:53", false},
	}
	for _, tc := range cases {
		got, _, _ := upstreamTLSMode(tc.addr)
		if got != tc.want {
			t.Errorf("upstreamTLSMode(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestUpstreamTLSModeInvalidURL(t *testing.T) {
	if _, _, err := upstreamTLSMode("https://%zz"); err == nil {
		t.Fatal("invalid upstream URL did not return an error")
	}
}

func TestNewForwardTrimsTLSPaths(t *testing.T) {
	_, _, caPEM := newTestCA(t, "mosdns-trim-ca")
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{
		Addr:  "https://127.0.0.1:1/dns-query",
		TLSCA: "  " + caFile + "  ",
	}}}, Opts{})
	if err != nil {
		t.Fatalf("whitespace tls_ca was rejected: %v", err)
	}
	_ = f.Close()
}

func TestNewForwardInsecureSkipVerifyWithCAAllowsNilLogger(t *testing.T) {
	_, _, caPEM := newTestCA(t, "mosdns-warn-ca")
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{
		Addr:               "https://127.0.0.1:1/dns-query",
		InsecureSkipVerify: true,
		TLSCA:              caFile,
	}}}, Opts{})
	if err != nil {
		t.Fatalf("NewForward: %v", err)
	}
	_ = f.Close()
}

func TestUpstreamTLSDoTClientCertificate(t *testing.T) {
	ca, caKey, caPEM := newTestCA(t, "mosdns-dot-ca")
	_, _, serverCert := newTestCert(t, ca, caKey, 2, "server", false)
	clientCertPEM, clientKeyPEM, _ := newTestCert(t, ca, caKey, 3, "client", true)

	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caFile := write("ca.crt", caPEM)
	clientCertFile := write("client.crt", clientCertPEM)
	clientKeyFile := write("client.key", clientKeyPEM)

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		query := make([]byte, n)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(query); err != nil {
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(q)
		wire, err := resp.Pack()
		if err != nil {
			return
		}
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wire)))
		if _, err := conn.Write(append(lenBuf[:], wire...)); err != nil {
			return
		}
	}()

	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{
		Addr:          "tls://" + ln.Addr().String(),
		TLSCA:         caFile,
		TLSClientCert: clientCertFile,
		TLSClientKey:  clientKeyFile,
	}}}, Opts{})
	if err != nil {
		t.Fatalf("NewForward: %v", err)
	}
	defer f.Close()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := f.us[0].u.ExchangeContext(ctx, wire)
	if err != nil {
		t.Fatalf("DoT mTLS exchange failed: %v", err)
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(*resp); err != nil {
		t.Fatalf("unpack DoT response: %v", err)
	}
	if !msg.Response {
		t.Fatal("response bit is not set")
	}
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("DoT server did not finish")
	}
}
