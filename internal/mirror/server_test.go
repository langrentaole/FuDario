package mirror

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNormalizeSessionKey(t *testing.T) {
	valid := "sk-ant-sid02-00000000000000000000000000000000000000000000"
	cases := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "bare", input: "  " + valid + " \n", want: valid},
		{name: "quoted", input: `"` + valid + `"`, want: valid},
		{name: "cookie header snippet", input: "lastActiveOrg=123; sessionKey=" + valid + "; Path=/; HttpOnly", want: valid},
		{name: "empty", input: "   ", wantErr: true},
		{name: "wrong prefix", input: "sk-proj-123456789012345678901234567890", wantErr: true},
		{name: "injection chars", input: valid + "\r\nSet-Cookie: evil=1", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeSessionKey(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOriginAndSandboxRewrites(t *testing.T) {
	origin := "http://127.0.0.1:4173"

	rawJSON := []byte(`{"web":"https://claude.ai/new","cdn":"https:\/\/assets-proxy.anthropic.com\/claude-ai\/v1\/app.js","uc":"https://www.claudeusercontent.com/","ws":"wss://claude.ai/ws"}`)
	rewritten := string(RewriteOrigins(rawJSON, origin))
	for _, want := range []string{
		`"web":"http://127.0.0.1:4173/new"`,
		`"cdn":"http:\/\/127.0.0.1:4173\/claude-live-cdn-r2\/claude-ai\/v1\/app.js"`,
		`"uc":"http://127.0.0.1:4173/claude-user-content/"`,
		`"ws":"ws://127.0.0.1:4173/ws"`,
	} {
		if !strings.Contains(rewritten, want) {
			t.Fatalf("missing %s in rewritten JSON: %s", want, rewritten)
		}
	}

	jsBundle := []byte(`const cfg={iframeSrc:"https://www.claudeusercontent.com/frame",allowedOrigin:u,getFile:fn};`)
	patchedJS := string(RewriteClaudeAssetBody(jsBundle, origin, "application/javascript; charset=utf-8"))
	if !strings.Contains(patchedJS, "http://127.0.0.1:4173/claude-user-content/frame") || !strings.Contains(patchedJS, "window.location.origin") {
		t.Fatalf("sandbox allowedOrigin bridge not applied: %s", patchedJS)
	}

	ucHTML := []byte(`<script src="/_next/static/chunks/main.js"></script><script>self.__NEXT={"allowedParentOrigins":["https://claude.ai"]}</script>`)
	patchedUC := string(RewriteUserContentBody(ucHTML, origin, "text/html; charset=utf-8"))
	if !strings.Contains(patchedUC, `"/claude-user-content/_next/static/chunks/main.js"`) {
		t.Fatalf("expected /claude-user-content/_next/ prefix, got: %s", patchedUC)
	}
	if !strings.Contains(patchedUC, `"allowedParentOrigins":["http://127.0.0.1:4173","https://claude.ai"]`) {
		t.Fatalf("expected publicOrigin injected into allowedParentOrigins, got: %s", patchedUC)
	}

	csp := "default-src 'self' https://claude.ai https://assets-proxy.anthropic.com; upgrade-insecure-requests; block-all-mixed-content"
	patchedCSP := RewriteCSP(csp, origin, false)
	if strings.Contains(patchedCSP, "upgrade-insecure-requests") || strings.Contains(patchedCSP, "block-all-mixed-content") {
		t.Fatalf("HTTP CSP must strip upgrade-insecure-requests: %s", patchedCSP)
	}
	if !strings.Contains(patchedCSP, "http://127.0.0.1:4173/claude-live-cdn-r2") {
		t.Fatalf("CSP static origin not rewritten: %s", patchedCSP)
	}

	ionHTML := []byte(`<!doctype html><html><head data-ion-no-sidebar="visit" data-other="1"><title>Claude</title></head><body>ok</body></html>`)
	cleanedHTML := string(StripIonVisitorHeadAttrs(ionHTML))
	if strings.Contains(cleanedHTML, "data-ion-no-sidebar") || !strings.Contains(cleanedHTML, `data-other="1"`) {
		t.Fatalf("unexpected head attribute stripping: %s", cleanedHTML)
	}
}

func TestServerSessionSwitchLogoutAndStreaming(t *testing.T) {
	skA := "sk-ant-sid02-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	skB := "sk-ant-sid02-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	orgA := "11111111-1111-1111-1111-111111111111"
	orgB := "22222222-2222-2222-2222-222222222222"

	var upstreamLogoutCalls atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookieHdr := r.Header.Get("Cookie")
		switch {
		case r.URL.Path == "/api/auth/logout" || r.URL.Path == "/logout":
			upstreamLogoutCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/api/organizations":
			switch {
			case strings.Contains(cookieHdr, "sessionKey="+skA):
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `[{"uuid":%q,"name":"Org A","capabilities":["chat"]}]`, orgA)
			case strings.Contains(cookieHdr, "sessionKey="+skB):
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `[{"uuid":%q,"name":"Org B","capabilities":["chat"]}]`, orgB)
			default:
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			}
		case r.URL.Path == "/new":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self' https://assets-proxy.anthropic.com; upgrade-insecure-requests")
			_, _ = fmt.Fprintf(w, `<html><head data-ion-no-sidebar="visit"></head><body>cookie=%s asset=https://assets-proxy.anthropic.com/app.js</body></html>`, cookieHdr)
		case strings.HasSuffix(r.URL.Path, "/completion"):
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("event: completion\ndata: {\"url\":\"https://www.claudeusercontent.com/preview\"}\n\n"))
			if fl != nil {
				fl.Flush()
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	projectRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()

	srv, err := NewServer(Config{
		Port:               4173,
		PublicDir:          filepath.Join(projectRoot, "public"),
		DataDir:            dataDir,
		ProxyURL:           "direct",
		ClaudeBaseURL:      upstream.URL,
		ClaudeAssetBaseURL: upstream.URL,
		UserContentBaseURL: upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Reject non-localhost Host header.
	reqBadHost := httptest.NewRequest(http.MethodGet, "http://evil.example.com:4173/", nil)
	reqBadHost.Host = "evil.example.com:4173"
	resBadHost := httptest.NewRecorder()
	srv.ServeHTTP(resBadHost, reqBadHost)
	if resBadHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host, got %d", resBadHost.Code)
	}

	// 2. Unauthenticated GET / serves minimalist SessionKey page with zero placeholder.
	reqHome := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4173/", nil)
	reqHome.Host = "127.0.0.1:4173"
	resHome := httptest.NewRecorder()
	srv.ServeHTTP(resHome, reqHome)
	if resHome.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", resHome.Code)
	}
	homeHTML := resHome.Body.String()
	if !strings.Contains(homeHTML, "<h1>SessionKey</h1>") || strings.Contains(strings.ToLower(homeHTML), "placeholder=") {
		t.Fatalf("entry HTML violated minimalist requirement: %s", homeHTML)
	}

	// 3. Login with Account A.
	loginBodyA, _ := json.Marshal(map[string]string{"sessionKey": skA})
	reqLoginA := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4173/_fudario/api/session", bytes.NewReader(loginBodyA))
	reqLoginA.Host = "127.0.0.1:4173"
	reqLoginA.Header.Set("Origin", "http://127.0.0.1:4173")
	resLoginA := httptest.NewRecorder()
	srv.ServeHTTP(resLoginA, reqLoginA)
	if resLoginA.Code != http.StatusOK {
		t.Fatalf("login A failed (%d): %s", resLoginA.Code, resLoginA.Body.String())
	}
	cookiesA := resLoginA.Result().Cookies()
	var sessCookieA *http.Cookie
	for _, ck := range cookiesA {
		if ck.Name == SessionCookieName && ck.Value != "" {
			sessCookieA = ck
		}
	}
	if sessCookieA == nil || !sessCookieA.HttpOnly {
		t.Fatalf("expected HttpOnly %s cookie", SessionCookieName)
	}

	// Verify persisted sessions.json has 0600 permissions.
	info, err := os.Stat(filepath.Join(dataDir, "sessions.json"))
	if err != nil {
		t.Fatalf("sessions.json not persisted: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on sessions.json, got %o", info.Mode().Perm())
	}

	// 4. Authenticated GET / redirects to /new, and GET /new injects Account A's credentials & rewrites HTML/CSP.
	reqAuthRoot := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4173/", nil)
	reqAuthRoot.Host = "127.0.0.1:4173"
	reqAuthRoot.AddCookie(sessCookieA)
	resAuthRoot := httptest.NewRecorder()
	srv.ServeHTTP(resAuthRoot, reqAuthRoot)
	if resAuthRoot.Code != http.StatusFound || resAuthRoot.Header().Get("Location") != "/new" {
		t.Fatalf("expected 302 to /new, got %d %q", resAuthRoot.Code, resAuthRoot.Header().Get("Location"))
	}

	reqNewA := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4173/new", nil)
	reqNewA.Host = "127.0.0.1:4173"
	reqNewA.AddCookie(sessCookieA)
	resNewA := httptest.NewRecorder()
	srv.ServeHTTP(resNewA, reqNewA)
	if resNewA.Code != http.StatusOK {
		t.Fatalf("GET /new failed: %d", resNewA.Code)
	}
	newBodyA := resNewA.Body.String()
	if !strings.Contains(newBodyA, "sessionKey="+skA) || !strings.Contains(newBodyA, "lastActiveOrg="+orgA) {
		t.Fatalf("Account A cookies not injected: %s", newBodyA)
	}
	if strings.Contains(newBodyA, sessCookieA.Value) {
		t.Fatalf("local fudario_session token leaked upstream: %s", newBodyA)
	}
	if !strings.Contains(newBodyA, "http://127.0.0.1:4173/claude-live-cdn-r2/app.js") || strings.Contains(newBodyA, "data-ion-no-sidebar") {
		t.Fatalf("HTML rewrite incomplete: %s", newBodyA)
	}
	if strings.Contains(resNewA.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests") {
		t.Fatalf("CSP still contains upgrade-insecure-requests: %s", resNewA.Header().Get("Content-Security-Policy"))
	}

	// 5. Switch directly to Account B while carrying Account A's cookie.
	loginBodyB, _ := json.Marshal(map[string]string{"sessionKey": skB})
	reqLoginB := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4173/_fudario/api/session", bytes.NewReader(loginBodyB))
	reqLoginB.Host = "127.0.0.1:4173"
	reqLoginB.Header.Set("Origin", "http://127.0.0.1:4173")
	reqLoginB.AddCookie(sessCookieA)
	resLoginB := httptest.NewRecorder()
	srv.ServeHTTP(resLoginB, reqLoginB)
	if resLoginB.Code != http.StatusOK {
		t.Fatalf("login B failed: %d %s", resLoginB.Code, resLoginB.Body.String())
	}
	// Old session A token must be retired immediately.
	if _, stillExists := srv.sessions.Get(sessCookieA.Value); stillExists {
		t.Fatalf("previous session A should have been retired on account switch")
	}
	var sessCookieB *http.Cookie
	for _, ck := range resLoginB.Result().Cookies() {
		if ck.Name == SessionCookieName && ck.Value != "" {
			sessCookieB = ck
		}
	}
	reqNewB := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4173/new", nil)
	reqNewB.Host = "127.0.0.1:4173"
	reqNewB.AddCookie(sessCookieB)
	// Even if stale lastActiveOrg=orgA cookie was sent, server must enforce orgB!
	reqNewB.AddCookie(&http.Cookie{Name: "lastActiveOrg", Value: orgA})
	resNewB := httptest.NewRecorder()
	srv.ServeHTTP(resNewB, reqNewB)
	if !strings.Contains(resNewB.Body.String(), "sessionKey="+skB) || !strings.Contains(resNewB.Body.String(), "lastActiveOrg="+orgB) {
		t.Fatalf("Account B isolation failed: %s", resNewB.Body.String())
	}

	// 6. Test SSE completion streaming origin rewrite.
	reqStream := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4173/api/organizations/"+orgB+"/chat_conversations/conv-1/completion", strings.NewReader(`{"prompt":"hi"}`))
	reqStream.Host = "127.0.0.1:4173"
	reqStream.Header.Set("Origin", "http://127.0.0.1:4173")
	reqStream.AddCookie(sessCookieB)
	resStream := httptest.NewRecorder()
	srv.ServeHTTP(resStream, reqStream)
	if resStream.Code != http.StatusOK || !strings.Contains(resStream.Body.String(), "http://127.0.0.1:4173/claude-user-content/preview") {
		t.Fatalf("SSE stream rewrite failed: %d %s", resStream.Code, resStream.Body.String())
	}

	// 7. Native Claude logout must clear local session WITHOUT calling upstream logout.
	reqLogout := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4173/api/auth/logout", nil)
	reqLogout.Host = "127.0.0.1:4173"
	reqLogout.Header.Set("Origin", "http://127.0.0.1:4173")
	reqLogout.AddCookie(sessCookieB)
	resLogout := httptest.NewRecorder()
	srv.ServeHTTP(resLogout, reqLogout)
	if resLogout.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", resLogout.Code)
	}
	if upstreamLogoutCalls.Load() != 0 {
		t.Fatalf("upstream logout MUST NOT be called, got %d calls", upstreamLogoutCalls.Load())
	}
	if _, stillExists := srv.sessions.Get(sessCookieB.Value); stillExists {
		t.Fatalf("session B must be deleted locally after logout")
	}
}
