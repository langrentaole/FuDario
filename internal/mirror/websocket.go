package mirror

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/gorilla/websocket"
	"golang.org/x/net/proxy"
)

const (
	maxWebSocketMessageBytes   = 8 << 20
	maxRetainedWebSocketBuffer = 64 << 10
)

func (s *Server) proxyWebSocket(w http.ResponseWriter, r *http.Request, sess Session) {
	target, err := url.Parse(s.claudeBaseURL)
	if err != nil {
		http.Error(w, "invalid upstream", http.StatusBadGateway)
		return
	}
	if strings.EqualFold(target.Scheme, "https") {
		target.Scheme = "wss"
	} else {
		target.Scheme = "ws"
	}
	target.Path = singleJoiningSlash(target.Path, r.URL.Path)
	target.RawQuery = r.URL.RawQuery

	header := make(http.Header)
	for k, vals := range r.Header {
		lower := strings.ToLower(k)
		if isHopHeader(lower) || lower == "cookie" || lower == "host" || lower == "origin" ||
			strings.HasPrefix(lower, "sec-websocket-") {
			continue
		}
		for _, v := range vals {
			header.Add(k, v)
		}
	}
	header.Set("Origin", strings.TrimRight(s.claudeBaseURL, "/"))
	header.Set("User-Agent", BrowserUserAgent)
	header.Set("Cookie", s.buildUpstreamCookie(r, sess))

	dialer, err := newWebSocketDialer(s.clients.ProxyURL())
	if err != nil {
		http.Error(w, "invalid proxy configuration", http.StatusBadGateway)
		return
	}
	dialer.Subprotocols = requestedSubprotocols(r.Header)
	serverConn, upstreamResp, err := dialer.DialContext(r.Context(), target.String(), header)
	if err != nil {
		if upstreamResp != nil {
			defer upstreamResp.Body.Close()
			_, _ = io.Copy(io.Discard, io.LimitReader(upstreamResp.Body, 4096))
			status := upstreamResp.StatusCode
			if status < 400 || status > 599 {
				status = http.StatusBadGateway
			}
			http.Error(w, http.StatusText(status), status)
			return
		}
		http.Error(w, "upstream websocket handshake failed", http.StatusBadGateway)
		return
	}
	defer serverConn.Close()

	upgrader := websocket.Upgrader{
		CheckOrigin: func(req *http.Request) bool {
			return s.isAllowedRequestOrigin(req)
		},
	}
	if selected := serverConn.Subprotocol(); selected != "" {
		upgrader.Subprotocols = []string{selected}
	}
	clientConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer clientConn.Close()

	clientConn.SetReadLimit(maxWebSocketMessageBytes)
	serverConn.SetReadLimit(maxWebSocketMessageBytes)
	done := make(chan struct{}, 2)
	go pipeWebSocketMessages(serverConn, clientConn, done)
	go pipeWebSocketMessages(clientConn, serverConn, done)
	<-done
}

func pipeWebSocketMessages(dst, src *websocket.Conn, done chan<- struct{}) {
	defer func() { done <- struct{}{} }()
	var msg bytes.Buffer
	for {
		mt, reader, err := src.NextReader()
		if err != nil {
			return
		}
		msg.Reset()
		if _, err := msg.ReadFrom(reader); err != nil {
			return
		}
		if err := dst.WriteMessage(mt, msg.Bytes()); err != nil {
			return
		}
		if msg.Cap() > maxRetainedWebSocketBuffer {
			msg = bytes.Buffer{}
		}
	}
}

func requestedSubprotocols(header http.Header) []string {
	var protocols []string
	for _, val := range header.Values("Sec-WebSocket-Protocol") {
		for _, proto := range strings.Split(val, ",") {
			if proto = strings.TrimSpace(proto); proto != "" {
				protocols = append(protocols, proto)
			}
		}
	}
	return protocols
}

func newWebSocketDialer(proxyURL string) (*websocket.Dialer, error) {
	dialer := *websocket.DefaultDialer
	dialer.Proxy = nil
	if proxyURL == "" {
		return &dialer, nil
	}
	parsed, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse websocket proxy: %w", err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
		dialer.Proxy = http.ProxyURL(parsed)
		dialer.NetDialContext = (&net.Dialer{}).DialContext
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if parsed.User != nil {
			password, _ := parsed.User.Password()
			auth = &proxy.Auth{User: parsed.User.Username(), Password: password}
		}
		socksDialer, err := proxy.SOCKS5("tcp", parsed.Host, auth, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("create socks5 dialer: %w", err)
		}
		ctxDialer, ok := socksDialer.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("socks5 dialer missing context support")
		}
		dialer.NetDialContext = ctxDialer.DialContext
	default:
		return nil, fmt.Errorf("unsupported websocket proxy scheme %q", parsed.Scheme)
	}
	return &dialer, nil
}
