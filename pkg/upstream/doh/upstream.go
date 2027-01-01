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

package doh

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	urlpkg "net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

const (
	defaultDoHTimeout = time.Second * 6
)

var nopLogger = zap.NewNop()

// Method is the HTTP method used to send a DoH query (RFC 8484).
type Method uint32

const (
	// MethodGet sends the query in the "dns" URL parameter (base64url).
	MethodGet Method = iota
	// MethodPost sends the query as the request body.
	MethodPost
	// MethodAuto starts with GET and falls back to POST when the server
	// rejects the request method, remembering the method that works.
	MethodAuto
)

func (m Method) String() string {
	switch m {
	case MethodPost:
		return "post"
	case MethodAuto:
		return "auto"
	default:
		return "get"
	}
}

// ParseMethod parses a method name. An empty name means MethodGet.
func ParseMethod(s string) (Method, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "get":
		return MethodGet, nil
	case "post":
		return MethodPost, nil
	case "auto":
		return MethodAuto, nil
	}
	return MethodGet, fmt.Errorf("invalid doh method %q, must be get, post or auto", s)
}

// switchTo returns the method to try after m was rejected.
func (m Method) switchTo() Method {
	if m == MethodPost {
		return MethodGet
	}
	return MethodPost
}

// statusErr is a non-200 response.
type statusErr struct {
	code int
	msg  string
}

func (e *statusErr) Error() string { return e.msg }

// methodRejected reports whether err means that the server refused the HTTP
// method instead of the DNS query. Servers that implement only one method
// usually answer the other one with 403 or 405. HTTP 400 is not a method
// signal: it means the request was understood but malformed, so switching the
// method would only change the traffic profile for nothing. Network errors,
// timeouts and 5xx responses do not tell anything about the method either and
// must not cause a switch.
func methodRejected(err error) bool {
	var se *statusErr
	if !errors.As(err, &se) {
		return false
	}
	switch se.code {
	case http.StatusForbidden, http.StatusMethodNotAllowed:
		return true
	}
	return false
}

// Upstream is a DNS-over-HTTPS (RFC 8484) upstream.
type Upstream struct {
	rt          http.RoundTripper
	logger      *zap.Logger // non-nil
	urlTemplate *urlpkg.URL
	reqTemplate *http.Request
	method      Method
	// current is the method that currently works for MethodAuto. It is only
	// updated by exchange() and only meaningful when method is MethodAuto.
	current atomic.Uint32
}

// NewUpstream creates a DoH upstream. method is normalized to MethodGet if it
// is not a valid Method value.
func NewUpstream(endPoint string, rt http.RoundTripper, logger *zap.Logger, method Method) (*Upstream, error) {
	req, err := http.NewRequest(http.MethodGet, endPoint, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to parse http request, %w", err)
	}

	req.Header["Accept"] = []string{"application/dns-message"}
	req.Header["User-Agent"] = nil // Don't let go http send a default user agent header.

	if logger == nil {
		logger = nopLogger
	}
	switch method {
	case MethodPost, MethodAuto:
	default:
		method = MethodGet
	}
	return &Upstream{
		rt:          rt,
		logger:      logger,
		urlTemplate: req.URL,
		reqTemplate: req,
		method:      method,
	}, nil
}

var (
	bufPool4k = pool.NewBytesBufPool(4096)
)

func (u *Upstream) ExchangeContext(ctx context.Context, q []byte) (*[]byte, error) {
	if len(q) < dnsutils.DnsHeaderLen {
		return nil, dnsutils.ErrPayloadTooSmall
	}
	// The wire copy must be made before the goroutine below starts, because
	// the caller is allowed to reuse q as soon as ExchangeContext returns.
	wire := make([]byte, len(q))
	copy(wire, q)

	// In order to maximize HTTP cache friendliness, DoH clients using media
	// formats that include the ID field from the DNS message header, such
	// as "application/dns-message", SHOULD use a DNS ID of 0 in every DNS
	// request.
	// https://tools.ietf.org/html/rfc8484#section-4.1
	//
	// RFC 8484 4.1 applies the same rule to POST bodies.
	wire[0] = 0
	wire[1] = 0

	type res struct {
		r   *[]byte
		err error
	}

	resChan := make(chan res, 1)
	go func() {
		// We overwrite the ctx with a fixed timeout context here.
		// Because the http package may close the underlay connection
		// if the context is done before the query is completed. This
		// reduces the connection reuse efficiency.
		ctx, cancel := context.WithTimeout(context.Background(), defaultDoHTimeout)
		defer cancel()
		r, err := u.exchange(ctx, wire)
		if err != nil {
			u.logger.Check(zap.WarnLevel, "exchange failed").Write(zap.Error(err))
		}
		resChan <- res{r: r, err: err}
	}()

	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case res := <-resChan:
		r := res.r
		err := res.err
		if r != nil {
			binary.BigEndian.PutUint16(*r, binary.BigEndian.Uint16(q))
		}
		return r, err
	}
}

// exchange sends wire according to the configured method. For MethodAuto it
// tries the remembered method first, then the other one if the server rejected
// the request method, and remembers the method that finally worked.
func (u *Upstream) exchange(ctx context.Context, wire []byte) (*[]byte, error) {
	if u.method != MethodAuto {
		return u.do(ctx, u.method, wire)
	}

	m := Method(u.current.Load())
	if m != MethodPost {
		m = MethodGet
	}
	var lastErr error
	for range 2 {
		r, err := u.do(ctx, m, wire)
		if err == nil {
			if stored := Method(u.current.Load()); stored != m {
				if u.current.CompareAndSwap(uint32(stored), uint32(m)) {
					u.logger.Info("doh method switched",
						zap.Stringer("from", stored),
						zap.Stringer("to", m),
						zap.String("url", u.logURL()),
					)
				}
			}
			return r, nil
		}
		if !methodRejected(err) {
			return nil, err
		}
		lastErr = err
		m = m.switchTo()
	}
	return nil, lastErr
}

func (u *Upstream) do(ctx context.Context, m Method, wire []byte) (*[]byte, error) {
	req, err := u.newRequest(ctx, m, wire)
	if err != nil {
		return nil, err
	}
	resp, err := u.rt.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()

	// check status code
	if resp.StatusCode != http.StatusOK {
		body1k, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		// Drain the rest of a bounded error body so an HTTP/1.1 connection can
		// be reused; larger bodies still fall back to closing the connection.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		msg := fmt.Sprintf("bad http status codes %d", resp.StatusCode)
		if len(body1k) > 0 {
			msg += fmt.Sprintf(" with body [%s]", body1k)
		}
		return nil, &statusErr{code: resp.StatusCode, msg: msg}
	}

	bb := bufPool4k.Get()
	defer bufPool4k.Release(bb)
	_, err = bb.ReadFrom(io.LimitReader(resp.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read http body: %w", err)
	}
	if bb.Len() < dnsutils.DnsHeaderLen {
		return nil, dnsutils.ErrPayloadTooSmall
	}
	payload := pool.GetBuf(bb.Len())
	copy(*payload, bb.Bytes())
	return payload, nil
}

// logURL returns the endpoint for logging without the parts that commonly
// carry credentials: the query string (DoH endpoints are often configured with
// a ?token=... suffix) and any userinfo password. The fragment is dropped as
// well since it is never sent to the server.
func (u *Upstream) logURL() string {
	u2 := *u.urlTemplate
	u2.RawQuery = ""
	u2.ForceQuery = false
	u2.Fragment = ""
	return u2.Redacted()
}

func (u *Upstream) newRequest(ctx context.Context, m Method, wire []byte) (*http.Request, error) {
	if m == MethodPost {
		req := u.reqTemplate.Clone(ctx)
		req.Method = http.MethodPost
		req.Body = io.NopCloser(bytes.NewReader(wire))
		req.ContentLength = int64(len(wire))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(wire)), nil
		}
		req.Header["Accept"] = []string{"application/dns-message"}
		req.Header["Content-Type"] = []string{"application/dns-message"}
		req.Header["User-Agent"] = nil
		return req, nil
	}

	queryLen := 4 + base64.RawURLEncoding.EncodedLen(len(wire))
	queryBuf := make([]byte, queryLen)
	p := 0
	p += copy(queryBuf, "dns=")

	// Padding characters for base64url MUST NOT be included.
	// See: https://tools.ietf.org/html/rfc8484#section-6.
	base64.RawURLEncoding.Encode(queryBuf[p:], wire)

	req := u.reqTemplate.Clone(ctx)
	req.URL = new(urlpkg.URL)
	*req.URL = *u.urlTemplate
	rawQuery := utils.BytesToStringUnsafe(queryBuf)
	if u.urlTemplate.RawQuery != "" {
		rawQuery = u.urlTemplate.RawQuery + "&" + rawQuery
	}
	req.URL.RawQuery = rawQuery
	return req, nil
}
