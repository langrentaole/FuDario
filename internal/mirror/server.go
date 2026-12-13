package mirror

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultClaudeBaseURL      = "https://claude.ai"
	defaultClaudeAssetBaseURL = "https://assets-proxy.anthropic.com"
	defaultUserContentBaseURL = "https://www.claudeusercontent.com"

	maxBufferedRequestBody  = 16 << 20  // 16 MiB buffered for HTTP/2 retry safety
	maxUploadRequestBody    = 256 << 20 // 256 MiB max upload stream
	maxBufferedResponseBody = 64 << 20  // 64 MiB max rewritable response
)

var claudeHashedAssetRegex = regexp.MustCompile(`^/claude-(?:live-cdn-r2|live-cdn|cdn)/claude-ai/v\d+/assets/(?:v\d+/)?[^/?]+-[A-Za-z0-9_-]{8}\.(?:m?js|css|woff2?|wasm|svg|png|webp|ico)$`)

type Config struct {
	Port               int
	PublicDir          string
	DataDir            string
	ProxyURL           string
	ClaudeBaseURL      string
	ClaudeAssetBaseURL string
	UserContentBaseURL string
}

type Server struct {
	port               int
	publicDir          string
	claudeBaseURL      string
	claudeAssetBaseURL string
	userContentBaseURL string
	sessions           *SessionStore
	clients            *ClientPool
	assets             *AssetCache
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("invalid port %d", cfg.Port)
	}
	if strings.TrimSpace(cfg.PublicDir) == "" {
		return nil, errors.New("publicDir is required")
	}
	claudeBase := strings.TrimRight(strings.TrimSpace(cfg.ClaudeBaseURL), "/")
	if claudeBase == "" {
		claudeBase = defaultClaudeBaseURL
	}
	assetBase := strings.TrimRight(strings.TrimSpace(cfg.ClaudeAssetBaseURL), "/")
	if assetBase == "" {
		assetBase = defaultClaudeAssetBaseURL
	}
	ucBase := strings.TrimRight(strings.TrimSpace(cfg.UserContentBaseURL), "/")
	if ucBase == "" {
		ucBase = defaultUserContentBaseURL
	}
	sessions, err := NewSessionStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	return &Server{
		port:               cfg.Port,
		publicDir:          cfg.PublicDir,
		claudeBaseURL:      claudeBase,
		claudeAssetBaseURL: assetBase,
		userContentBaseURL: ucBase,
		sessions:           sessions,
		clients:            NewClientPool(cfg.ProxyURL),
		assets:             NewAssetCache(),
	}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-FuDario", "1")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if !s.isAllowedHost(r.Host) {
		writeJSONError(w, http.StatusForbidden, "只接受本机访问。")
		return
	}

	reqPath := r.URL.Path
	if reqPath == "" {
		reqPath = "/"
	}
	if strings.Contains(reqPath, "\\") {
		writeJSONError(w, http.StatusBadRequest, "请求路径不正确。")
		return
	}

	// Enforce strict same-origin protection for all state-changing & logout endpoints.
	if (isStateChangingMethod(r.Method) || isLogoutEndpoint(reqPath, r.URL.Query())) && !s.isAllowedRequestOrigin(r) {
		writeJSONError(w, http.StatusForbidden, "请求来源不匹配。")
		return
	}

	// Instance liveness check used by duplicate `npm start` detection.
	if r.Method == http.MethodHead && (reqPath == "/" || reqPath == "/_fudario/healthz") {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method == http.MethodGet && reqPath == "/_fudario/healthz" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	// Serve FuDario's minimalist entry static assets.
	if assetFile, contentType, ok := entryStaticAsset(reqPath); ok && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		s.serveLocalAsset(w, r, assetFile, contentType)
		return
	}

	// SessionKey validation & binding API.
	if reqPath == "/_fudario/api/session" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法。")
			return
		}
		s.handleCreateSession(w, r)
		return
	}

	// Safe local logout & account-switching routes (NEVER forwarded to claude.ai,
	// so switching accounts never revokes the user's real SessionKey upstream).
	if reqPath == "/_fudario/api/logout" || reqPath == "/api/auth/logout" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法。")
			return
		}
		s.clearLocalSession(w, r)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if reqPath == "/logout" || reqPath == "/auth/logout" || reqPath == "/_fudario/logout" {
		s.clearLocalSession(w, r)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if reqPath == "/login" || reqPath == "/auth/login" || reqPath == "/auth/login/" || reqPath == "/switch" || reqPath == "/_fudario/login" || reqPath == "/_fudario/switch" {
		if r.URL.Query().Get("from") == "logout" {
			s.clearLocalSession(w, r)
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.serveEntryHTML(w, r)
			return
		}
	}

	// Short-circuit browser RUM / telemetry / Cloudflare beacons locally.
	if strings.HasPrefix(reqPath, "/_fudario/pixel") {
		const gif1x1 = "GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
		w.Header().Set("Content-Type", "image/gif")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(gif1x1)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, gif1x1)
		}
		return
	}
	if isLocalTelemetryNoisePath(reqPath) {
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	// Public credential-less Claude static CDN & claudeusercontent Artifact sandbox runtime.
	if isClaudeStaticAssetPath(reqPath) {
		s.serveClaudeStaticAsset(w, r)
		return
	}
	if isClaudeUserContentPath(reqPath) {
		s.serveClaudeUserContent(w, r)
		return
	}

	sess, authenticated := s.resolveSession(r)

	// Root "/" serves the minimalist SessionKey input page when unauthenticated,
	// and redirects directly into "/new" when authenticated.
	if reqPath == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if !authenticated {
			s.serveEntryHTML(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/new", http.StatusFound)
		return
	}

	if !authenticated {
		if isBrowserDocumentNavigation(r) {
			s.clearSessionCookies(w)
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "authentication_error",
				"message": "SessionKey 未登录或已失效，请重新输入。",
			},
		})
		return
	}

	if isWebSocketUpgrade(r) {
		s.proxyWebSocket(w, r, sess)
		return
	}

	s.proxyClaudeWeb(w, r, sess)
}

func (s *Server) isAllowedHost(host string) bool {
	portStr := strconv.Itoa(s.port)
	return strings.EqualFold(host, "127.0.0.1:"+portStr) || strings.EqualFold(host, "localhost:"+portStr)
}

func (s *Server) publicOrigin(r *http.Request) string {
	host := r.Host
	if !s.isAllowedHost(host) {
		host = "127.0.0.1:" + strconv.Itoa(s.port)
	}
	return "http://" + host
}

func (s *Server) isAllowedRequestOrigin(r *http.Request) bool {
	switch strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")) {
	case "", "same-origin", "none":
	default:
		return false
	}
	if len(r.Header.Values("Origin")) > 1 || len(r.Header.Values("Referer")) > 1 {
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme != "http" || !s.isAllowedHost(parsed.Host) || parsed.Path != "" || parsed.RawQuery != "" {
			return false
		}
	}
	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		parsed, err := url.Parse(referer)
		if err != nil || parsed.Scheme != "http" || !s.isAllowedHost(parsed.Host) {
			return false
		}
	}
	return true
}

func entryStaticAsset(reqPath string) (filename, contentType string, ok bool) {
	switch reqPath {
	case "/_fudario/app.js", "/app.js":
		return "app.js", "text/javascript; charset=utf-8", true
	case "/_fudario/styles.css", "/styles.css":
		return "styles.css", "text/css; charset=utf-8", true
	case "/_fudario/anthropic-sans.woff2", "/anthropic-sans.woff2":
		return "anthropic-sans.woff2", "font/woff2", true
	case "/_fudario/anthropic-sans-roman-fallback.woff2", "/anthropic-sans-roman-fallback.woff2":
		return "anthropic-sans-roman-fallback.woff2", "font/woff2", true
	default:
		return "", "", false
	}
}

func (s *Server) serveEntryHTML(w http.ResponseWriter, r *http.Request) {
	content, err := os.ReadFile(filepath.Join(s.publicDir, "index.html"))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "入口页面加载失败。")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Content-Length", strconv.Itoa(len(content)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(content)
	}
}

func (s *Server) serveLocalAsset(w http.ResponseWriter, r *http.Request, filename, contentType string) {
	clean := path.Clean("/" + filename)
	fullPath := filepath.Join(s.publicDir, strings.TrimPrefix(clean, "/"))
	content, err := os.ReadFile(fullPath)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "资源不存在。")
		return
	}
	w.Header().Set("Content-Type", contentType)
	if strings.HasSuffix(filename, ".woff2") {
		w.Header().Set("Cache-Control", "public, max-age=86400")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(content)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(content)
	}
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	reader := io.LimitReader(r.Body, 8192)
	raw, err := io.ReadAll(reader)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求内容读取失败。")
		return
	}
	var payload struct {
		SessionKey string `json:"sessionKey"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求内容格式有误。")
		return
	}
	sessionKey, err := NormalizeSessionKey(payload.SessionKey)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	probe, err := VerifySessionKey(r.Context(), s.clients, s.claudeBaseURL, sessionKey)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrSessionKeyUnauthorized) || errors.Is(err, ErrNoOrganizationFound) {
			status = http.StatusUnauthorized
		}
		writeJSONError(w, status, err.Error())
		return
	}

	prevID := ""
	if ck, ckErr := r.Cookie(SessionCookieName); ckErr == nil {
		prevID = strings.TrimSpace(ck.Value)
	}
	created, err := s.sessions.CreateOrReplace(prevID, Session{
		SessionKey:     sessionKey,
		OrganizationID: probe.PrimaryOrgID,
		KnownOrgIDs:    probe.KnownOrgIDs,
		Organization:   probe.PrimaryOrgName,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "创建本地会话失败。")
		return
	}
	if len(probe.SetCookies) > 0 {
		s.sessions.AbsorbUpstreamCookies(created.ID, probe.SetCookies)
		if refreshed, ok := s.sessions.Get(created.ID); ok {
			created = refreshed
		}
	}

	s.clearClaudeResidueCookies(w)
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    created.ID,
		Path:     "/",
		MaxAge:   int(sessionMaxAge.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     "lastActiveOrg",
		Value:    created.OrganizationID,
		Path:     "/",
		MaxAge:   int(sessionMaxAge.Seconds()),
		SameSite: http.SameSiteLaxMode,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"organizationId": created.OrganizationID,
		"accountScope":   created.AccountScope,
		"redirectTo":     "/new",
	})
}

func (s *Server) resolveSession(r *http.Request) (Session, bool) {
	ck, err := r.Cookie(SessionCookieName)
	if err != nil || strings.TrimSpace(ck.Value) == "" {
		return Session{}, false
	}
	return s.sessions.Get(strings.TrimSpace(ck.Value))
}

func (s *Server) clearLocalSession(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(SessionCookieName); err == nil && strings.TrimSpace(ck.Value) != "" {
		s.sessions.Delete(strings.TrimSpace(ck.Value))
	}
	s.clearSessionCookies(w)
}

func (s *Server) clearSessionCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	s.clearClaudeResidueCookies(w)
}

func (s *Server) clearClaudeResidueCookies(w http.ResponseWriter) {
	for _, name := range []string{"lastActiveOrg", "sessionKey", "sessionKeyLC", "sessionKeyV3LC", "routingHint", "activitySessionId"} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			Expires:  time.Unix(1, 0),
			MaxAge:   -1,
			SameSite: http.SameSiteLaxMode,
		})
	}
}

func (s *Server) buildUpstreamCookie(r *http.Request, sess Session) string {
	activeOrg := sess.OrganizationID
	if ck, err := r.Cookie("lastActiveOrg"); err == nil {
		candidate := strings.TrimSpace(ck.Value)
		if sess.AllowsOrg(candidate) {
			activeOrg = candidate
		}
	}

	parts := []string{"sessionKey=" + sess.SessionKey}
	if activeOrg != "" {
		parts = append(parts, "lastActiveOrg="+activeOrg)
	}
	seen := map[string]bool{
		"sessionKey":        true,
		"lastActiveOrg":     true,
		SessionCookieName:   true,
		"sessionKeyLC":      true,
		"sessionKeyV3LC":    true,
	}
	for k, v := range sess.UpstreamCookies {
		if k != "" && v != "" && !seen[k] {
			parts = append(parts, k+"="+v)
			seen[k] = true
		}
	}
	for _, ck := range r.Cookies() {
		if ck == nil || seen[ck.Name] || strings.HasPrefix(ck.Name, "fudario_") || strings.HasPrefix(ck.Name, "xbar_") || strings.HasPrefix(ck.Name, "__Host-") {
			continue
		}
		val := strings.TrimSpace(ck.Value)
		if val == "" || strings.ContainsAny(val, ";\r\n") {
			continue
		}
		parts = append(parts, ck.Name+"="+val)
		seen[ck.Name] = true
	}
	return strings.Join(parts, "; ")
}

func (s *Server) serveClaudeStaticAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	publicOrigin := s.publicOrigin(r)
	upstreamPath := r.URL.Path
	for _, pfx := range []string{ClaudeStaticPrefix, ClaudePrevStaticPrefix, ClaudeLegacyStaticPfx} {
		trimmedPfx := strings.TrimSuffix(pfx, "/")
		if strings.HasPrefix(upstreamPath, trimmedPfx) {
			upstreamPath = strings.TrimPrefix(upstreamPath, trimmedPfx)
			break
		}
	}
	if upstreamPath == "" {
		upstreamPath = "/"
	}
	targetURL := s.claudeAssetBaseURL + upstreamPath
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}

	cacheKey := "cdn\x00" + publicOrigin + "\x00" + r.URL.Path + "?" + r.URL.RawQuery
	asset, err := s.assets.Do(cacheKey, func() (CachedAsset, error) {
		return s.fetchPublicUpstreamAsset(r.Context(), targetURL, s.claudeAssetBaseURL, func(body []byte, ct string) []byte {
			return RewriteClaudeAssetBody(body, publicOrigin, ct)
		}, nil)
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "Claude 静态资源暂时不可用。")
		return
	}

	if asset.ContentType != "" {
		w.Header().Set("Content-Type", asset.ContentType)
	}
	if asset.StatusCode >= 200 && asset.StatusCode < 300 {
		if claudeHashedAssetRegex.MatchString(r.URL.Path) {
			w.Header().Set("Cache-Control", "public, max-age=3600, stale-while-revalidate=86400")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(asset.Body)))
	w.WriteHeader(asset.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = w.Write(asset.Body)
	}
}

func (s *Server) serveClaudeUserContent(w http.ResponseWriter, r *http.Request) {
	publicOrigin := s.publicOrigin(r)
	upstreamPath := strings.TrimPrefix(r.URL.Path, strings.TrimSuffix(ClaudeUserContentPrefix, "/"))
	if upstreamPath == "" {
		upstreamPath = "/"
	}
	targetURL := s.userContentBaseURL + upstreamPath
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}

	isCacheableStatic := (r.Method == http.MethodGet || r.Method == http.MethodHead) && isCacheableUserContentStatic(upstreamPath)
	if isCacheableStatic {
		cacheKey := "uc\x00" + publicOrigin + "\x00" + upstreamPath + "?" + r.URL.RawQuery
		asset, err := s.assets.Do(cacheKey, func() (CachedAsset, error) {
			return s.fetchPublicUpstreamAsset(r.Context(), targetURL, s.userContentBaseURL, func(body []byte, ct string) []byte {
				return RewriteUserContentBody(body, publicOrigin, ct)
			}, func(policies []string) []string {
				return rewriteUserContentCSPHeaders(policies, publicOrigin)
			})
		})
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, "Claude 预览服务暂时不可用。")
			return
		}
		w.Header().Del("X-Frame-Options")
		if asset.ContentType != "" {
			w.Header().Set("Content-Type", asset.ContentType)
		}
		for _, csp := range asset.CSP {
			w.Header().Add("Content-Security-Policy", csp)
		}
		w.Header().Set("Cache-Control", "public, max-age=3600, stale-while-revalidate=86400")
		w.Header().Set("Content-Length", strconv.Itoa(len(asset.Body)))
		w.WriteHeader(asset.StatusCode)
		if r.Method != http.MethodHead {
			_, _ = w.Write(asset.Body)
		}
		return
	}

	client := s.clients.Get(publicClientScope)
	req := client.R().SetContext(r.Context()).DisableAutoReadResponse()
	for k, vals := range r.Header {
		lower := strings.ToLower(k)
		if isHopHeader(lower) || shouldStripProxyHeader(lower) ||
			lower == "cookie" || lower == "authorization" || lower == "host" ||
			lower == "content-length" || lower == "accept-encoding" ||
			lower == "if-none-match" || lower == "if-modified-since" {
			continue
		}
		if lower == "origin" {
			req.SetHeader("Origin", s.userContentBaseURL)
			continue
		}
		if lower == "referer" {
			req.SetHeader("Referer", s.userContentBaseURL+"/")
			continue
		}
		for i, v := range vals {
			if i == 0 {
				req.SetHeader(k, v)
			} else {
				req.Headers.Add(k, v)
			}
		}
	}
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBufferedRequestBody+1))
		if err != nil || len(body) > maxBufferedRequestBody {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "预览请求内容过大。")
			return
		}
		if len(body) > 0 {
			req.SetBodyBytes(body)
		}
	}

	resp, err := req.Send(r.Method, targetURL)
	if err != nil || resp == nil || resp.Response == nil {
		writeJSONError(w, http.StatusBadGateway, "Claude 预览服务暂时不可用。")
		return
	}
	rawResp := resp.Response
	if err := DecompressResponseBody(rawResp); err != nil {
		_ = rawResp.Body.Close()
		writeJSONError(w, http.StatusBadGateway, "Claude 预览响应解压失败。")
		return
	}
	defer rawResp.Body.Close()

	for name, vals := range rawResp.Header {
		lower := strings.ToLower(name)
		if isHopHeader(lower) || lower == "set-cookie" || lower == "content-length" ||
			lower == "x-frame-options" || lower == "content-security-policy" ||
			lower == "strict-transport-security" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(name, string(RewriteUserContentOrigins([]byte(v), publicOrigin)))
		}
	}
	for _, csp := range rewriteUserContentCSPHeaders(rawResp.Header.Values("Content-Security-Policy"), publicOrigin) {
		w.Header().Add("Content-Security-Policy", csp)
	}
	w.Header().Set("Cache-Control", "no-store")

	ct := rawResp.Header.Get("Content-Type")
	if !IsRewritableContentType(ct) {
		w.WriteHeader(rawResp.StatusCode)
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, rawResp.Body)
		}
		return
	}
	body, err := io.ReadAll(io.LimitReader(rawResp.Body, maxBufferedResponseBody+1))
	if err != nil || len(body) > maxBufferedResponseBody {
		writeJSONError(w, http.StatusBadGateway, "Claude 预览资源过大。")
		return
	}
	body = RewriteUserContentBody(body, publicOrigin, ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(rawResp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (s *Server) fetchPublicUpstreamAsset(
	ctx context.Context,
	targetURL string,
	upstreamOrigin string,
	rewriteFn func(body []byte, contentType string) []byte,
	cspFn func(rawPolicies []string) []string,
) (CachedAsset, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	client := s.clients.Get(publicClientScope)
	resp, err := client.R().
		SetContext(fetchCtx).
		DisableAutoReadResponse().
		SetHeader("Origin", upstreamOrigin).
		SetHeader("Referer", upstreamOrigin+"/").
		Send(http.MethodGet, targetURL)
	if err != nil || resp == nil || resp.Response == nil {
		if err == nil {
			err = errors.New("nil upstream asset response")
		}
		return CachedAsset{}, err
	}
	rawResp := resp.Response
	if err := DecompressResponseBody(rawResp); err != nil {
		_ = rawResp.Body.Close()
		return CachedAsset{}, err
	}
	defer rawResp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(rawResp.Body, maxBufferedResponseBody+1))
	if err != nil || len(body) > maxBufferedResponseBody {
		if err == nil {
			err = errors.New("asset too large")
		}
		return CachedAsset{}, err
	}
	ct := rawResp.Header.Get("Content-Type")
	if IsRewritableContentType(ct) && rewriteFn != nil {
		body = rewriteFn(body, ct)
	}
	var csps []string
	if cspFn != nil {
		csps = cspFn(rawResp.Header.Values("Content-Security-Policy"))
	}
	return CachedAsset{
		StatusCode:  rawResp.StatusCode,
		ContentType: ct,
		CSP:         csps,
		Body:        body,
		ExpiresAt:   time.Now().Add(assetCacheTTL),
	}, nil
}

func rewriteUserContentCSPHeaders(policies []string, publicOrigin string) []string {
	if strings.TrimSpace(strings.Join(policies, "")) == "" {
		return []string{"default-src 'self' https: data: blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:; style-src 'self' 'unsafe-inline' https:; connect-src 'self' https:; worker-src 'self' blob:; img-src 'self' https: data: blob:; font-src 'self' https: data:; frame-src 'self' blob:; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"}
	}
	var out []string
	for _, field := range policies {
		for _, policy := range strings.Split(field, ",") {
			if strings.TrimSpace(policy) == "" {
				continue
			}
			out = append(out, RewriteCSP(policy, publicOrigin, true))
		}
	}
	return out
}

func (s *Server) proxyClaudeWeb(w http.ResponseWriter, r *http.Request, sess Session) {
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	publicOrigin := s.publicOrigin(r)
	targetURL := s.claudeBaseURL + r.URL.Path
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}

	client := s.clients.Get(sess.AccountScope)
	reqCtx, cancel := context.WithCancel(r.Context())
	defer cancel()

	req := client.R().SetContext(reqCtx).DisableAutoReadResponse()

	// Forward safe browser headers while normalizing Origin, Referer, UA, and Cookie.
	for name, vals := range r.Header {
		lower := strings.ToLower(name)
		if isHopHeader(lower) || shouldStripProxyHeader(lower) ||
			lower == "cookie" || lower == "host" || lower == "content-length" ||
			lower == "accept-encoding" || lower == "origin" || lower == "referer" ||
			lower == "user-agent" || strings.HasPrefix(lower, "sec-ch-ua") {
			continue
		}
		for i, v := range vals {
			if i == 0 {
				req.SetHeader(name, v)
			} else {
				req.Headers.Add(name, v)
			}
		}
	}
	req.SetHeader("User-Agent", BrowserUserAgent)
	req.SetHeader("Sec-Ch-Ua", BrowserSecChUA)
	req.SetHeader("Sec-Ch-Ua-Mobile", "?0")
	req.SetHeader("Sec-Ch-Ua-Platform", `"macOS"`)
	req.SetHeader("Origin", s.claudeBaseURL)
	req.SetHeader("Referer", s.rewriteOutgoingReferer(r.Header.Get("Referer"), publicOrigin))
	if r.Header.Get("anthropic-client-platform") == "" && (strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/edge-api/")) {
		req.SetHeader("anthropic-client-platform", "web_claude_ai")
	}
	req.SetHeader("Cookie", s.buildUpstreamCookie(r, sess))

	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		if r.ContentLength > maxBufferedRequestBody {
			if r.ContentLength > maxUploadRequestBody {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "上传文件超过大小限制。")
				return
			}
			req.SetContext(WithRequestContentLength(reqCtx, r.ContentLength))
			req.SetBody(http.MaxBytesReader(w, r.Body, maxUploadRequestBody))
		} else {
			body, err := io.ReadAll(io.LimitReader(r.Body, maxBufferedRequestBody+1))
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, "读取请求内容失败。")
				return
			}
			if len(body) > maxBufferedRequestBody {
				// Unknown/chunked body larger than 16 MiB: stream remaining bytes are not replayable,
				// so reject over-limit unknown-length payloads cleanly.
				writeJSONError(w, http.StatusRequestEntityTooLarge, "请求内容过大。")
				return
			}
			if len(body) > 0 {
				body = bytes.ReplaceAll(body, []byte(publicOrigin), []byte(s.claudeBaseURL))
				req.SetBodyBytes(body)
			}
		}
	}

	resp, err := req.Send(r.Method, targetURL)
	if err != nil || resp == nil || resp.Response == nil {
		writeJSONError(w, http.StatusBadGateway, "连接 Claude 失败，请稍后重试。")
		return
	}
	rawResp := resp.Response
	if err := DecompressResponseBody(rawResp); err != nil {
		_ = rawResp.Body.Close()
		writeJSONError(w, http.StatusBadGateway, "读取 Claude 响应失败。")
		return
	}
	defer rawResp.Body.Close()

	// Absorb safe upstream Set-Cookie rotations/Cloudflare sticky cookies without leaking them to localhost.
	if newOrg := s.sessions.AbsorbUpstreamCookies(sess.ID, rawResp.Cookies()); newOrg != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     "lastActiveOrg",
			Value:    newOrg,
			Path:     "/",
			MaxAge:   int(sessionMaxAge.Seconds()),
			SameSite: http.SameSiteLaxMode,
		})
	}

	// If upstream explicitly redirects a browser document navigation to /login,
	// the SessionKey has expired upstream: clear the dead local session and return to "/" cleanly.
	if isRedirectStatus(rawResp.StatusCode) && isBrowserDocumentNavigation(r) {
		loc := strings.TrimSpace(rawResp.Header.Get("Location"))
		rewrittenLoc := string(RewriteOrigins([]byte(loc), publicOrigin))
		if isLoginLocation(rewrittenLoc, publicOrigin) {
			s.clearLocalSession(w, r)
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}
	if r.Method == http.MethodGet && r.URL.Path == "/api/organizations" &&
		(rawResp.StatusCode == http.StatusUnauthorized || (rawResp.StatusCode == http.StatusForbidden && !IsCloudflareChallengeResponse(rawResp))) {
		s.clearLocalSession(w, r)
	}

	ct := rawResp.Header.Get("Content-Type")
	lowerCT := strings.ToLower(ct)
	isEventStream := strings.Contains(lowerCT, "text/event-stream") || (isStreamingRoute(r.Method, r.URL.Path) && rawResp.StatusCode >= 200 && rawResp.StatusCode < 300)

	if isEventStream {
		s.writeProxiedHeaders(w, r, rawResp, publicOrigin)
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(rawResp.StatusCode)
		if r.Method == http.MethodHead {
			return
		}
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}
		reader := bufio.NewReaderSize(rawResp.Body, 32*1024)
		for {
			line, readErr := reader.ReadBytes('\n')
			if len(line) > 0 {
				rewritten := RewriteOrigins(line, publicOrigin)
				if _, writeErr := w.Write(rewritten); writeErr != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			if readErr != nil {
				return
			}
		}
	}

	s.writeProxiedHeaders(w, r, rawResp, publicOrigin)
	if r.Method == http.MethodGet && isClaudePreviewResourcePath(r.URL.Path) {
		applyPreviewFrameHeaders(w, r, ct)
	} else if r.Method == http.MethodGet && (strings.HasPrefix(r.URL.Path, "/artifact/") || strings.HasPrefix(r.URL.Path, "/code/artifact/") || strings.HasPrefix(r.URL.Path, "/code/frame/")) {
		w.Header().Del("X-Frame-Options")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	}

	if !IsRewritableContentType(ct) {
		w.WriteHeader(rawResp.StatusCode)
		if r.Method != http.MethodHead {
			buf := make([]byte, 32*1024)
			_, _ = io.CopyBuffer(w, rawResp.Body, buf)
		}
		return
	}

	body, err := io.ReadAll(io.LimitReader(rawResp.Body, maxBufferedResponseBody+1))
	if err != nil || len(body) > maxBufferedResponseBody {
		writeJSONError(w, http.StatusBadGateway, "Claude 响应内容过大。")
		return
	}
	body = RewriteOrigins(body, publicOrigin)
	if strings.Contains(lowerCT, "text/html") {
		body = StripIonVisitorHeadAttrs(body)
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(rawResp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (s *Server) writeProxiedHeaders(w http.ResponseWriter, r *http.Request, resp *http.Response, publicOrigin string) {
	for name, vals := range resp.Header {
		lower := strings.ToLower(name)
		if isHopHeader(lower) || lower == "set-cookie" || lower == "content-length" ||
			lower == "strict-transport-security" || lower == "alt-svc" {
			continue
		}
		if lower == "content-security-policy" {
			for _, v := range vals {
				rewritten := RewriteCSP(v, publicOrigin, false)
				if rewritten != "" {
					w.Header().Add("Content-Security-Policy", rewritten)
				}
			}
			continue
		}
		for _, v := range vals {
			w.Header().Add(name, string(RewriteOrigins([]byte(v), publicOrigin)))
		}
	}
}

func (s *Server) rewriteOutgoingReferer(rawReferer, publicOrigin string) string {
	rawReferer = strings.TrimSpace(rawReferer)
	if rawReferer == "" {
		return s.claudeBaseURL + "/"
	}
	if strings.HasPrefix(rawReferer, publicOrigin) {
		rest := strings.TrimPrefix(rawReferer, publicOrigin)
		if rest == "" {
			rest = "/"
		}
		return s.claudeBaseURL + rest
	}
	return s.claudeBaseURL + "/"
}

func applyPreviewFrameHeaders(w http.ResponseWriter, r *http.Request, rawContentType string) {
	forceDownload := r.URL.Query().Get("download") == "1" || strings.HasSuffix(strings.ToLower(r.URL.Path), "/wiggle/download-file")
	if forceDownload {
		if disp := w.Header().Get("Content-Disposition"); disp != "" {
			_, params, _ := mime.ParseMediaType(disp)
			w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", params))
		}
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
		return
	}
	mediaType, _, _ := mime.ParseMediaType(rawContentType)
	w.Header().Del("X-Frame-Options")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	switch {
	case mediaType == "text/html" || mediaType == "application/xhtml+xml":
		w.Header().Set("Content-Security-Policy", "sandbox allow-scripts allow-downloads; frame-ancestors 'self'; default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' data: blob: https:; style-src 'unsafe-inline' data: https:; img-src data: blob: https: http:; font-src data: https:; media-src data: blob: https:; connect-src https:; worker-src blob:; frame-src https:; base-uri 'none'; form-action 'none'")
	case mediaType == "image/svg+xml":
		w.Header().Set("Content-Security-Policy", "sandbox; frame-ancestors 'self'; default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src 'self' data: blob: https:; font-src data: https:; base-uri 'none'; form-action 'none'")
	default:
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'; default-src 'self' data: blob:; img-src 'self' data: blob:; media-src 'self' data: blob:; object-src 'self' data: blob:")
	}
}

func isClaudeStaticAssetPath(p string) bool {
	return strings.HasPrefix(p, ClaudeStaticPrefix) ||
		strings.HasPrefix(p, ClaudePrevStaticPrefix) ||
		strings.HasPrefix(p, ClaudeLegacyStaticPfx)
}

func isClaudeUserContentPath(p string) bool {
	trimmed := strings.TrimSuffix(ClaudeUserContentPrefix, "/")
	return p == trimmed || strings.HasPrefix(p, ClaudeUserContentPrefix)
}

func isCacheableUserContentStatic(upstreamPath string) bool {
	if strings.Contains(upstreamPath, "..") {
		return false
	}
	for _, pfx := range []string{"/_next/static/", "/libs/", "/assets/", "/fonts/"} {
		if strings.HasPrefix(upstreamPath, pfx) {
			return true
		}
	}
	return false
}

func isClaudePreviewResourcePath(reqPath string) bool {
	lower := strings.ToLower(strings.TrimSpace(reqPath))
	if !strings.HasPrefix(lower, "/api/") {
		return false
	}
	return (strings.Contains(lower, "/files/") && (strings.HasSuffix(lower, "/preview") || strings.HasSuffix(lower, "/document_pdf") || strings.HasSuffix(lower, "/contents"))) ||
		strings.Contains(lower, "/wiggle/download-file") ||
		strings.Contains(lower, "/wiggle/preview-file")
}

func isLocalTelemetryNoisePath(reqPath string) bool {
	return strings.HasPrefix(reqPath, "/edge-api/client-health") ||
		reqPath == "/api/event_logging" ||
		strings.HasPrefix(reqPath, "/api/event_logging/") ||
		strings.HasPrefix(reqPath, "/cdn-cgi/rum") ||
		strings.HasPrefix(reqPath, "/cdn-cgi/challenge-platform/")
}

func isStreamingRoute(method, reqPath string) bool {
	trimmed := strings.ToLower(strings.TrimRight(reqPath, "/"))
	if method == http.MethodGet && strings.HasPrefix(trimmed, "/api/") && strings.HasSuffix(trimmed, "/mcp/v2/bootstrap") {
		return true
	}
	if method != http.MethodPost {
		return false
	}
	if !strings.Contains(trimmed, "/chat_conversations/") && !strings.Contains(trimmed, "/chat_conversations_v2/") {
		return false
	}
	for _, suffix := range []string{
		"/completion",
		"/retry_completion",
		"/completion2",
		"/retry_completion2",
		"/completion3",
		"/retry_completion3",
		"/completion_v2",
		"/stream_completion",
		"/append_message",
		"/continue_completion",
		"/regenerate",
	} {
		if strings.HasSuffix(trimmed, suffix) {
			return true
		}
	}
	return false
}

func isBrowserDocumentNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/edge-api/") || strings.HasPrefix(p, "/v1/") || strings.HasPrefix(p, "/_next/") || strings.HasPrefix(p, "/i18n/") {
		return false
	}
	if r.Header.Get("RSC") == "1" {
		return false
	}
	if dest := strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")); dest != "" {
		return strings.EqualFold(dest, "document")
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") {
		return true
	}
	return filepath.Ext(filepath.Base(p)) == ""
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func isStateChangingMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func isLogoutEndpoint(reqPath string, query url.Values) bool {
	switch reqPath {
	case "/logout", "/auth/logout", "/api/auth/logout", "/_fudario/logout", "/_fudario/api/logout":
		return true
	case "/login", "/auth/login", "/auth/login/":
		return query.Get("from") == "logout"
	default:
		return false
	}
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func isLoginLocation(loc, publicOrigin string) bool {
	loc = strings.TrimSpace(loc)
	if strings.HasPrefix(loc, publicOrigin) {
		loc = strings.TrimPrefix(loc, publicOrigin)
	}
	parsed, err := url.Parse(loc)
	if err != nil {
		return false
	}
	p := strings.TrimRight(parsed.Path, "/")
	return p == "/login" || p == "/auth/login"
}

func isHopHeader(lower string) bool {
	switch lower {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func shouldStripProxyHeader(lower string) bool {
	return lower == "forwarded" || lower == "x-real-ip" || lower == "true-client-ip" || lower == "cdn-loop" ||
		strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "cf-")
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	default:
		return a + b
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{"error":"internal error"}`)
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
