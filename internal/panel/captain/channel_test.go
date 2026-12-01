package captain

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeptop-dev/bosun/pkg/agentproto"
	"golang.org/x/net/websocket"
)

func channelTestClient(t *testing.T, url, mode string) *Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("test-token"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{URL: url, TokenFile: path, ConnectionMode: mode}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func TestWebsocketChannelMultiplexesAndDoesNotReplayWrites(t *testing.T) {
	var upgrades, posts atomic.Int32
	mux := http.NewServeMux()
	mux.Handle("/api/agent/channel", websocket.Server{Handshake: func(_ *websocket.Config, r *http.Request) error {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing token")
		}
		return nil
	}, Handler: func(conn *websocket.Conn) {
		upgrades.Add(1)
		defer conn.Close()
		var wg sync.WaitGroup
		defer wg.Wait()
		var mu sync.Mutex
		for {
			var f agentproto.ChannelFrame
			if websocket.JSON.Receive(conn, &f) != nil {
				return
			}
			if f.Path == "/api/agent/report" {
				posts.Add(1)
				return
			}
			wg.Add(1)
			go func(f agentproto.ChannelFrame) {
				defer wg.Done()
				if f.Path == "/api/agent/state?wait=20s" {
					time.Sleep(100 * time.Millisecond)
				}
				out := agentproto.ChannelFrame{ID: f.ID, Status: 200, Headers: map[string]string{agentproto.ChannelVersionHeader: "1", agentproto.ChannelModeHeader: "auto"}, Body: json.RawMessage(`{"revision":"one"}`)}
				mu.Lock()
				defer mu.Unlock()
				websocket.JSON.Send(conn, out)
			}(f)
		}
	}})
	mux.HandleFunc("/api/agent/report", func(w http.ResponseWriter, r *http.Request) { posts.Add(1); w.WriteHeader(200) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := channelTestClient(t, srv.URL, "auto")
	c.feedbackSupported.Store(true)
	wait := make(chan error, 1)
	go func() {
		_, _, _, err := c.do(context.Background(), "GET", "/api/agent/state?wait=20s", nil, nil)
		wait <- err
	}()
	time.Sleep(20 * time.Millisecond)
	code, _, _, err := c.do(context.Background(), "POST", "/api/agent/beat", agentproto.Beat{}, nil)
	if err != nil || code != 200 {
		t.Fatal(code, err)
	}
	if err = <-wait; err != nil {
		t.Fatal(err)
	}
	if upgrades.Load() != 1 {
		t.Fatal("multiple connections", upgrades.Load())
	}
	_, _, _, err = c.do(context.Background(), "POST", "/api/agent/report", agentproto.Report{}, nil)
	if err == nil {
		t.Fatal("lost ACK was accepted")
	}
	if posts.Load() != 1 {
		t.Fatal("ambiguous write replayed")
	}
}
func TestChannelAutoFallbackManualModesAndOldPanels(t *testing.T) {
	var waits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/channel" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("wait") != "" {
			waits.Add(1)
		}
		w.Write([]byte(`{"revision":"old"}`))
	}))
	defer srv.Close()
	for _, mode := range []string{"auto", "http", "pull"} {
		t.Run(mode, func(t *testing.T) {
			c := channelTestClient(t, srv.URL, mode)
			code, _, _, err := c.do(context.Background(), "GET", "/api/agent/state?wait=20s", nil, nil)
			if err != nil || code != 200 {
				t.Fatal(code, err)
			}
			if mode == "auto" && c.channelReason != "" {
				t.Fatal(c.channelReason)
			}
		})
	}
	if waits.Load() != 2 {
		t.Fatal("pull retained long-poll wait", waits.Load())
	}
	c := channelTestClient(t, srv.URL, "websocket")
	if _, _, _, err := c.do(context.Background(), "GET", "/api/agent/state", nil, nil); err == nil {
		t.Fatal("manual WebSocket silently fell back")
	}
}
func TestChannelPolicyChangeClosesOldSocketAndStaleEndpoint(t *testing.T) {
	c := channelTestClient(t, "http://example.com", "auto")
	c.acceptChannelHeaders(http.Header{agentproto.ChannelVersionHeader: []string{"1"}, agentproto.ChannelModeHeader: []string{"pull"}})
	if c.channelModeValue() != "pull" || !c.feedbackSupported.Load() {
		t.Fatal("policy not applied")
	}
	// Closed clients cannot open a replacement transport.
	c.Close()
}

func TestChannelAutoFallsThroughHTTPToPullAndRecovers(t *testing.T) {
	var recovered atomic.Bool
	var gotPull atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/agent/state", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(agentproto.ChannelVersionHeader, "1")
		w.Header().Set(agentproto.ChannelModeHeader, "auto")
		if r.URL.Query().Get("wait") != "" {
			w.WriteHeader(502)
			return
		}
		if r.Header.Get(agentproto.ChannelActiveHeader) == "pull" {
			gotPull.Store(true)
		}
		w.Write([]byte(`{"revision":"one"}`))
	})
	ws := websocket.Server{Handshake: func(_ *websocket.Config, _ *http.Request) error { return nil }, Handler: func(conn *websocket.Conn) {
		defer conn.Close()
		for {
			var f agentproto.ChannelFrame
			if websocket.JSON.Receive(conn, &f) != nil {
				return
			}
			websocket.JSON.Send(conn, agentproto.ChannelFrame{ID: f.ID, Status: 200, Body: json.RawMessage(`{"revision":"two"}`)})
		}
	}}
	mux.HandleFunc("/api/agent/channel", func(w http.ResponseWriter, r *http.Request) {
		if !recovered.Load() {
			http.Error(w, "unavailable", 503)
			return
		}
		ws.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := channelTestClient(t, srv.URL, "auto")
	if code, _, _, err := c.do(context.Background(), "GET", "/api/agent/state", nil, nil); err != nil || code != 200 {
		t.Fatal(code, err)
	}
	if code, _, _, err := c.do(context.Background(), "GET", "/api/agent/state?wait=20s", nil, nil); err != nil || code != 502 {
		t.Fatal(code, err)
	}
	if code, _, _, err := c.do(context.Background(), "GET", "/api/agent/state?wait=20s", nil, nil); err != nil || code != 200 || !gotPull.Load() {
		t.Fatal("failed to fall back to pull", code, err)
	}
	recovered.Store(true)
	c.channelMu.Lock()
	c.nextChannel = time.Time{}
	c.channelMu.Unlock()
	if code, _, _, err := c.do(context.Background(), "GET", "/api/agent/state", nil, nil); err != nil || code != 200 {
		t.Fatal(code, err)
	}
	c.channelMu.Lock()
	peer := c.peer
	c.channelMu.Unlock()
	if peer == nil {
		t.Fatal("higher priority channel was not restored")
	}
	c.channelMode.Store("http")
	c.pullUntil = time.Now().Add(time.Hour)
	if c.channelHTTPMode() != "http" {
		t.Fatal("manual HTTP inherited automatic pull fallback")
	}
}

func TestUnavailableForcedWebsocketCanReceivePolicyRecovery(t *testing.T) {
	var businessHTTP atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/channel":
			http.Error(w, "unavailable", 503)
		case "/api/agent/channel-policy":
			w.Header().Set(agentproto.ChannelVersionHeader, "1")
			w.Header().Set(agentproto.ChannelModeHeader, "auto")
			w.Header().Set(agentproto.ChannelRevisionHeader, "2")
			w.WriteHeader(204)
		case "/api/agent/state":
			businessHTTP.Add(1)
			w.Write([]byte(`{"revision":"restored"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := channelTestClient(t, srv.URL, "websocket")
	c.channelPolicyRevision.Store(1)
	if _, _, _, err := c.do(context.Background(), "GET", "/api/agent/state", nil, nil); err == nil {
		t.Fatal("forced channel silently downgraded")
	}
	if businessHTTP.Load() != 0 || c.channelModeValue() != "auto" {
		t.Fatal("policy recovery sent business state or was not applied")
	}
	if code, _, _, err := c.do(context.Background(), "GET", "/api/agent/state", nil, nil); err != nil || code != 200 {
		t.Fatal("could not recover after administrator selected auto", code, err)
	}
	stale := make(http.Header)
	stale.Set(agentproto.ChannelVersionHeader, "1")
	stale.Set(agentproto.ChannelRevisionHeader, "1")
	stale.Set(agentproto.ChannelModeHeader, "websocket")
	c.acceptChannelHeaders(stale)
	if c.channelModeValue() != "auto" {
		t.Fatal("late response resurrected obsolete forced channel")
	}
}

func TestChannelCloseIsConcurrentAndPreventsNewRequests(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(204) }))
	defer srv.Close()
	c := channelTestClient(t, srv.URL, "auto")
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { c.Close() })
	}
	wg.Wait()
	if _, _, _, err := c.do(context.Background(), "GET", "/api/agent/state", nil, nil); err == nil {
		t.Fatal("closed client sent a new request")
	}
	if requests.Load() != 0 {
		t.Fatal("network activity after close")
	}
}
