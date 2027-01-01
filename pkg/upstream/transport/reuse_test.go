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

package transport

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func Test_ReuseConnTransport(t *testing.T) {
	const idleTimeout = time.Second * 5
	r := require.New(t)

	po := ReuseConnOpts{
		DialContext: func(ctx context.Context) (NetConn, error) {
			return newDummyEchoNetConn(0, 0, 0), nil
		},
		IdleTimeout: idleTimeout,
	}
	rt := NewReuseConnTransport(po)
	defer rt.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q := new(dns.Msg)
	q.SetQuestion("test.", dns.TypeA)
	queryPayload, err := q.Pack()
	r.NoError(err)
	concurrentQueryNum := 10
	for l := 0; l < 4; l++ {
		wg := new(sync.WaitGroup)
		for i := 0; i < concurrentQueryNum; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := rt.ExchangeContext(ctx, queryPayload)
				if err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if t.Failed() {
			return
		}
	}

	rt.m.Lock()
	connNum := len(rt.conns)
	idledConnNum := len(rt.idleConns)
	rt.m.Unlock()

	r.Equal(0, connNum-idledConnNum, "there should be no active conn")
	r.Equal(concurrentQueryNum, connNum)
	r.Equal(concurrentQueryNum, idledConnNum, "all conn should be in idle status")
}

func Test_ReuseConnTransport_Read_err_and_close(t *testing.T) {
	const idleTimeout = time.Second * 5
	r := require.New(t)

	po := ReuseConnOpts{
		DialContext: func(ctx context.Context) (NetConn, error) {
			return newDummyEchoNetConn(1, 0, 0), nil // 100% read err
		},
		IdleTimeout: idleTimeout,
	}
	rt := NewReuseConnTransport(po)
	defer rt.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q := new(dns.Msg)
	q.SetQuestion("test.", dns.TypeA)
	queryPayload, err := q.Pack()
	r.NoError(err)

	wg := new(sync.WaitGroup)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := rt.ExchangeContext(ctx, queryPayload)
			r.Error(err)
		}()
		if t.Failed() {
			return
		}
	}
	wg.Wait()

	rt.m.Lock()
	connNum := len(rt.conns)
	idledConnNum := len(rt.idleConns)
	rt.m.Unlock()

	r.Equal(0, connNum)
	r.Equal(0, idledConnNum)
}

// closeLocksTransportConn is a NetConn whose Close takes the transport lock.
// ReuseConnTransport.Close must release that lock before closing connections:
// readLoop's closeWithErr holds the connection's closeOnce and then takes the
// transport lock, so holding it across conn.Close() deadlocks with readLoop.
type closeLocksTransportConn struct {
	NetConn
	rt      *ReuseConnTransport
	readErr chan struct{}
}

func (c *closeLocksTransportConn) Read([]byte) (int, error) {
	<-c.readErr
	return 0, errors.New("read err")
}

func (c *closeLocksTransportConn) Close() error {
	c.rt.m.Lock()
	c.rt.m.Unlock()
	return c.NetConn.Close()
}

func Test_ReuseConnTransport_CloseDoesNotHoldLockWhileClosingConn(t *testing.T) {
	rt := NewReuseConnTransport(ReuseConnOpts{
		DialContext: func(context.Context) (NetConn, error) {
			return nil, errors.New("dial is not used in this test")
		},
	})
	conn := &closeLocksTransportConn{
		NetConn: newDummyEchoNetConn(0, 0, 0),
		rt:      rt,
		readErr: make(chan struct{}),
	}
	if rc := rt.newReusableConn(conn); rc == nil {
		t.Fatal("newReusableConn returned nil")
	}

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = rt.Close()
	}()

	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		close(conn.readErr)
		t.Fatal("Close deadlocked while holding the transport lock across conn.Close")
	}
	close(conn.readErr)
}

func Test_ReuseConnTransport_conn_lose_and_close(t *testing.T) {
	r := require.New(t)
	po := ReuseConnOpts{
		DialContext: func(ctx context.Context) (NetConn, error) {
			return newDummyEchoNetConn(0, time.Second, 0), nil // 100% read timeout
		},
	}
	rt := NewReuseConnTransport(po)
	defer rt.Close()
	rt.testWaitRespTimeout = time.Millisecond * 1

	q := new(dns.Msg)
	q.SetQuestion("test.", dns.TypeA)
	queryPayload, err := q.Pack()
	r.NoError(err)

	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*50)
	defer cancel()
	_, err = rt.ExchangeContext(ctx, queryPayload) // canceled ctx
	r.Error(err)

	time.Sleep(time.Millisecond * 100)

	rt.m.Lock()
	connNum := len(rt.conns)
	idledConnNum := len(rt.idleConns)
	rt.m.Unlock()

	// connection should be closed and removed
	r.Equal(0, connNum)
	r.Equal(0, idledConnNum)
}
