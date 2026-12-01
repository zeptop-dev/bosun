package captain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zeptop-dev/bosun/pkg/agentproto"
	"golang.org/x/net/websocket"
)

type channelPeer struct {
	conn    *websocket.Conn
	origin  string
	mu      sync.Mutex
	write   sync.Mutex
	next    uint64
	pending map[uint64]chan agentproto.ChannelFrame
	done    chan struct{}
	once    sync.Once
}

func (p *channelPeer) close() { p.once.Do(func() { close(p.done); _ = p.conn.Close() }) }
func (p *channelPeer) read() {
	defer p.close()
	for {
		_ = p.conn.SetReadDeadline(time.Now().Add(65 * time.Second))
		var f agentproto.ChannelFrame
		if websocket.JSON.Receive(p.conn, &f) != nil {
			return
		}
		p.mu.Lock()
		ch := p.pending[f.ID]
		p.mu.Unlock()
		if ch != nil {
			select {
			case ch <- f:
			default:
			}
		}
	}
}
func (p *channelPeer) roundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	var err error
	if req.Body != nil {
		body, err = io.ReadAll(io.LimitReader(req.Body, agentproto.ChannelMaxBytes))
		if err != nil {
			return nil, err
		}
	}
	p.mu.Lock()
	if len(p.pending) >= 8 {
		p.mu.Unlock()
		return nil, errors.New("agent channel busy")
	}
	p.next++
	id := p.next
	ch := make(chan agentproto.ChannelFrame, 1)
	p.pending[id] = ch
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.pending, id); p.mu.Unlock() }()
	f := agentproto.ChannelFrame{ID: id, Method: req.Method, Path: req.URL.RequestURI(), Headers: map[string]string{}, Body: body}
	for k, v := range req.Header {
		if len(v) > 0 && k != "Authorization" {
			f.Headers[k] = v[0]
		}
	}
	p.write.Lock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err = websocket.JSON.Send(p.conn, f)
	p.write.Unlock()
	if err != nil {
		p.close()
		return nil, errors.New("agent channel send failed")
	}
	select {
	case <-req.Context().Done():
		p.close()
		return nil, req.Context().Err()
	case <-p.done:
		return nil, errors.New("agent channel disconnected")
	case r := <-ch:
		if r.Status < 100 || r.Status > 599 {
			p.close()
			return nil, errors.New("invalid agent channel response")
		}
		h := make(http.Header)
		for k, v := range r.Headers {
			h.Set(k, v)
		}
		return &http.Response{StatusCode: r.Status, Header: h, Body: io.NopCloser(bytes.NewReader(r.Body)), Request: req}, nil
	}
}
func (c *Client) channelModeValue() string {
	if mode, ok := c.channelMode.Load().(string); ok && agentproto.ValidChannelMode(mode) {
		return mode
	}
	if agentproto.ValidChannelMode(c.cfg.ConnectionMode) {
		return c.cfg.ConnectionMode
	}
	return "auto"
}
func (c *Client) channelHTTPMode() string {
	c.channelMu.Lock()
	defer c.channelMu.Unlock()
	if c.channelModeValue() == "pull" || c.channelModeValue() == "auto" && time.Now().Before(c.pullUntil) {
		return "pull"
	}
	return "http"
}
func (c *Client) closeChannel() {
	c.channelMu.Lock()
	defer c.channelMu.Unlock()
	if c.peer != nil {
		c.peer.close()
		c.peer = nil
	}
}
func (c *Client) channelRequest(hc *http.Client, req *http.Request) (*http.Response, error) {
	select {
	case <-c.stop:
		return nil, errors.New("captain client closed")
	default:
	}
	mode := c.channelModeValue()
	eligible := req.URL.Path == "/api/agent/state" || req.URL.Path == "/api/agent/report" || req.URL.Path == "/api/agent/beat" || req.URL.Path == "/api/agent/feedback"
	if !eligible {
		return hc.Do(req)
	}
	req.Header.Set(agentproto.ChannelVersionHeader, agentproto.ChannelVersion)
	if mode == "auto" && c.feedbackSupported.Load() || mode == "websocket" {
		p, err := c.getChannel(req.Context(), req, mode)
		if p != nil {
			req.Header.Set(agentproto.ChannelActiveHeader, "websocket")
			resp, e := p.roundTrip(req)
			if e != nil {
				c.channelMu.Lock()
				c.nextChannel = time.Now().Add(c.channelRetryDelay())
				c.channelReason = "websocket_unavailable"
				c.channelMu.Unlock()
			}
			return resp, e // Never replay an ambiguous write on another transport.
		}
		if mode == "websocket" {
			c.refreshChannelPolicy(req.Context())
			return nil, err
		}
	}
	active := c.channelHTTPMode()
	req.Header.Set(agentproto.ChannelActiveHeader, active)
	c.channelMu.Lock()
	reason := c.channelReason
	c.channelMu.Unlock()
	req.Header.Set(agentproto.ChannelReasonHeader, reason)
	if active == "pull" && req.Method == "GET" {
		q := req.URL.Query()
		q.Del("wait")
		req.URL.RawQuery = q.Encode()
	}
	resp, err := hc.Do(req)
	if mode == "auto" && req.Method == "GET" && (err != nil || resp != nil && (resp.StatusCode >= 500 || resp.StatusCode == 400 || resp.StatusCode == 408)) {
		c.channelMu.Lock()
		c.pullUntil = time.Now().Add(c.channelRetryDelay())
		c.channelReason = "http_unavailable"
		c.channelMu.Unlock()
	}
	return resp, err
}
func (c *Client) getChannel(ctx context.Context, req *http.Request, mode string) (*channelPeer, error) {
	c.channelMu.Lock()
	defer c.channelMu.Unlock()
	select {
	case <-c.stop:
		return nil, errors.New("agent channel closed")
	default:
	}
	origin := req.URL.Scheme + "://" + req.URL.Host
	if c.peer != nil {
		select {
		case <-c.peer.done:
			c.peer = nil
		default:
			if c.peer.origin == origin {
				return c.peer, nil
			}
			c.peer.close()
			c.peer = nil
		}
	}
	if mode == "auto" && time.Now().Before(c.nextChannel) {
		return nil, errors.New("agent channel retry cooling down")
	}
	// Honor existing custom transports/proxies by retaining their HTTP path;
	// never silently bypass a configured proxy or custom TLS trust policy.
	config, err := websocket.NewConfig(strings.Replace(origin, "http", "ws", 1)+"/api/agent/channel", origin)
	if err != nil {
		return nil, err
	}
	if transport := c.http.Transport; transport != nil {
		if t, ok := transport.(*http.Transport); ok {
			if t.TLSClientConfig != nil {
				config.TlsConfig = t.TLSClientConfig.Clone()
			}
			if t.DialContext != nil || t.DialTLSContext != nil || t.Proxy != nil {
				return c.channelUnsupported()
			}
		} else {
			return c.channelUnsupported()
		}
	} else if proxy, err := http.ProxyFromEnvironment(req); err != nil || proxy != nil {
		return c.channelUnsupported()
	}
	config.Header = make(http.Header)
	config.Header.Set("Authorization", req.Header.Get("Authorization"))
	config.Header.Set(agentproto.ChannelVersionHeader, agentproto.ChannelVersion)
	dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := config.DialContext(dctx)
	if err != nil {
		c.nextChannel = time.Now().Add(c.channelRetryDelay())
		c.channelReason = "websocket_unavailable"
		return nil, fmt.Errorf("agent websocket unavailable")
	}
	conn.MaxPayloadBytes = agentproto.ChannelMaxBytes
	p := &channelPeer{conn: conn, origin: origin, pending: map[uint64]chan agentproto.ChannelFrame{}, done: make(chan struct{})}
	c.peer = p
	c.channelReason = ""
	c.pullUntil = time.Time{}
	go p.read()
	return p, nil
}
func (c *Client) channelUnsupported() (*channelPeer, error) {
	c.nextChannel = time.Now().Add(c.channelRetryDelay())
	c.channelReason = "proxy_transport"
	return nil, errors.New("websocket unavailable for configured proxy/transport")
}
func (c *Client) acceptChannelHeaders(h http.Header) {
	c.channelPolicyMu.Lock()
	defer c.channelPolicyMu.Unlock()
	if h.Get(agentproto.ChannelVersionHeader) != agentproto.ChannelVersion {
		return
	}
	c.feedbackSupported.Store(true)
	mode := h.Get(agentproto.ChannelModeHeader)
	if !agentproto.ValidChannelMode(mode) {
		return
	}
	revision := uint64(0)
	if value := h.Get(agentproto.ChannelRevisionHeader); value != "" {
		parsed, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return
		}
		revision = parsed
	}
	for {
		previous := c.channelPolicyRevision.Load()
		if revision < previous {
			return
		}
		if c.channelPolicyRevision.CompareAndSwap(previous, revision) {
			break
		}
	}
	{
		previous := c.channelModeValue()
		c.channelMode.Store(mode)
		if previous != mode {
			c.closeChannel()
			c.channelMu.Lock()
			c.nextChannel = time.Time{}
			c.pullUntil = time.Time{}
			c.channelReason = ""
			c.channelMu.Unlock()
		}
	}
}

// Feedback is best-effort execution evidence; it never ACKs traffic.
func (c *Client) Feedback(ctx context.Context, in agentproto.Feedback) error {
	if !c.feedbackSupported.Load() {
		return nil
	}
	code, _, _, err := c.do(ctx, http.MethodPost, "/api/agent/feedback", in, nil)
	if err == nil && code != 204 {
		err = fmt.Errorf("captain: feedback status %d", code)
	}
	return err
}

// Stable per-process jitter prevents a fleet reconnecting in one burst.
func (c *Client) channelRetryDelay() time.Duration {
	delay := 2 * time.Minute
	if len(c.configSession) > 0 {
		delay += time.Duration(c.configSession[0]%31) * time.Second
	}
	return delay
}

func (c *Client) refreshChannelPolicy(parent context.Context) {
	c.channelMu.Lock()
	if time.Now().Before(c.nextChannelPolicy) {
		c.channelMu.Unlock()
		return
	}
	c.nextChannelPolicy = time.Now().Add(5 * time.Second)
	c.channelMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	_, _, _, _ = c.do(ctx, http.MethodGet, "/api/agent/channel-policy", nil, nil)
}
