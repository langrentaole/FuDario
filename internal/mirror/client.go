package mirror

import (
	"compress/flate"
	"compress/gzip"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/imroc/req/v3"
	"github.com/klauspost/compress/zstd"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/sync/singleflight"
)

const (
	BrowserUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
	BrowserSecChUA   = `"Not_A Brand";v="8", "Chromium";v="133", "Google Chrome";v="133"`

	upstreamResponseHeaderTimeout = 5 * time.Minute
	upstreamIdleConnTimeout       = 90 * time.Second
	clientIdleTTL                 = 30 * time.Minute
	clientMaxEntries              = 128
	publicClientScope             = "public"

	assetCacheMaxBytes      = 128 << 20
	assetCacheMaxEntryBytes = 10 << 20
	assetCacheTTL           = 30 * time.Minute
)

var (
	ErrSessionKeyUnauthorized = errors.New("SessionKey 无效或已过期。")
	ErrCloudflareChallenge    = errors.New("连接 Claude 受阻（Cloudflare 验证），请检查本机网络或代理。")
	ErrNoOrganizationFound    = errors.New("该 SessionKey 未关联可用组织。")
)

type clientCacheKey struct {
	proxyURL string
	scope    string
}

type clientCacheEntry struct {
	key      clientCacheKey
	client   *req.Client
	lastUsed atomic.Int64
	element  *list.Element
}

// ClientPool maintains per-(proxy, accountScope) Chrome-133 uTLS HTTP/2 clients
// so distinct SessionKeys never share a pooled connection or cookie state.
type ClientPool struct {
	lookup   sync.Map
	mu       sync.Mutex
	byScope  map[string]*clientCacheEntry
	lru      *list.List
	proxyURL string
}

func NewClientPool(explicitProxyURL string) *ClientPool {
	return &ClientPool{
		byScope:  make(map[string]*clientCacheEntry),
		lru:      list.New(),
		proxyURL: resolveOutboundProxy(explicitProxyURL),
	}
}

func (p *ClientPool) ProxyURL() string {
	return p.proxyURL
}

func resolveOutboundProxy(explicit string) string {
	for _, candidate := range []string{
		explicit,
		os.Getenv("CLAUDE_PROXY_URL"),
		os.Getenv("HTTPS_PROXY"),
		os.Getenv("https_proxy"),
		os.Getenv("ALL_PROXY"),
		os.Getenv("all_proxy"),
	} {
		normalized := normalizeProxyURL(candidate)
		if normalized != "" {
			return normalized
		}
	}
	return ""
}

func normalizeProxyURL(raw string) string {
	p := strings.TrimSpace(raw)
	lower := strings.ToLower(p)
	switch {
	case p == "" || lower == "direct" || lower == "direct://":
		return ""
	case strings.HasPrefix(lower, "sock5://"):
		return "socks5://" + p[len("sock5://"):]
	case strings.HasPrefix(lower, "socks5h://"):
		return "socks5://" + p[len("socks5h://"):]
	default:
		return p
	}
}

func (p *ClientPool) Get(scope string) *req.Client {
	if strings.TrimSpace(scope) == "" {
		scope = publicClientScope
	}
	key := clientCacheKey{proxyURL: p.proxyURL, scope: scope}
	if val, ok := p.lookup.Load(key); ok {
		entry := val.(*clientCacheEntry)
		now := time.Now()
		if time.Duration(now.UnixNano()-entry.lastUsed.Load()) < time.Second {
			return entry.client
		}
		p.mu.Lock()
		expired := p.evictIdleLocked(now)
		alive := entry.element != nil
		if alive {
			entry.lastUsed.Store(now.UnixNano())
			p.lru.MoveToFront(entry.element)
		}
		p.mu.Unlock()
		closeIdleClients(expired)
		if alive {
			return entry.client
		}
	}

	c := req.C().
		SetProxy(nil).
		SetCookieJar(nil).
		SetTimeout(0).
		ImpersonateChrome().
		SetTLSFingerprint(utls.HelloChrome_133).
		SetRedirectPolicy(req.NoRedirectPolicy())

	for _, name := range []string{"Pragma", "Cache-Control", "Upgrade-Insecure-Requests", "Sec-Fetch-User"} {
		c.Headers.Del(name)
	}
	c.GetTransport().WrapRoundTripFunc(restoreRequestContentLength)
	c.GetTransport().
		SetMaxIdleConns(64).
		SetMaxConnsPerHost(64).
		SetIdleConnTimeout(upstreamIdleConnTimeout).
		SetTLSHandshakeTimeout(10 * time.Second).
		SetResponseHeaderTimeout(upstreamResponseHeaderTimeout)

	if p.proxyURL != "" {
		if _, err := url.Parse(p.proxyURL); err == nil {
			c.SetProxyURL(p.proxyURL)
		} else {
			c.SetProxy(func(*http.Request) (*url.URL, error) {
				return nil, errors.New("invalid outbound proxy URL")
			})
		}
	}

	c.SetCommonHeaders(map[string]string{
		"accept":             "*/*",
		"accept-language":    "zh-CN,zh;q=0.9,en;q=0.8",
		"user-agent":         BrowserUserAgent,
		"sec-ch-ua":          BrowserSecChUA,
		"sec-ch-ua-mobile":   "?0",
		"sec-ch-ua-platform": `"macOS"`,
		"sec-fetch-dest":     "empty",
		"sec-fetch-mode":     "cors",
		"sec-fetch-site":     "same-origin",
	})

	return p.put(key, c)
}

func (p *ClientPool) put(key clientCacheKey, client *req.Client) *req.Client {
	p.mu.Lock()
	now := time.Now()
	closed := p.evictIdleLocked(now)
	if val, ok := p.lookup.Load(key); ok {
		entry := val.(*clientCacheEntry)
		entry.lastUsed.Store(now.UnixNano())
		p.lru.MoveToFront(entry.element)
		p.mu.Unlock()
		closeIdleClients(append(closed, client))
		return entry.client
	}
	if key.scope != publicClientScope {
		if prev, ok := p.byScope[key.scope]; ok {
			closed = append(closed, p.removeLocked(prev))
		}
	}
	entry := &clientCacheEntry{key: key, client: client}
	entry.lastUsed.Store(now.UnixNano())
	entry.element = p.lru.PushFront(entry)
	p.lookup.Store(key, entry)
	if key.scope != publicClientScope {
		p.byScope[key.scope] = entry
	}
	for p.lru.Len() > clientMaxEntries {
		closed = append(closed, p.removeLocked(p.lru.Back().Value.(*clientCacheEntry)))
	}
	p.mu.Unlock()
	closeIdleClients(closed)
	return client
}

func (p *ClientPool) evictIdleLocked(now time.Time) []*req.Client {
	var expired []*req.Client
	for {
		back := p.lru.Back()
		if back == nil {
			break
		}
		entry := back.Value.(*clientCacheEntry)
		if time.Duration(now.UnixNano()-entry.lastUsed.Load()) < clientIdleTTL {
			break
		}
		expired = append(expired, p.removeLocked(entry))
	}
	return expired
}

func (p *ClientPool) removeLocked(entry *clientCacheEntry) *req.Client {
	p.lru.Remove(entry.element)
	entry.element = nil
	p.lookup.Delete(entry.key)
	if p.byScope[entry.key.scope] == entry {
		delete(p.byScope, entry.key.scope)
	}
	return entry.client
}

func closeIdleClients(clients []*req.Client) {
	for _, c := range clients {
		if c != nil {
			c.GetTransport().CloseIdleConnections()
		}
	}
}

type requestContentLengthKey struct{}

func WithRequestContentLength(ctx context.Context, length int64) context.Context {
	return context.WithValue(ctx, requestContentLengthKey{}, length)
}

func restoreRequestContentLength(next http.RoundTripper) req.HttpRoundTripFunc {
	return func(request *http.Request) (*http.Response, error) {
		if length, ok := request.Context().Value(requestContentLengthKey{}).(int64); ok && length > 0 && request.Body != nil && request.ContentLength == 0 {
			request.ContentLength = length
		}
		return next.RoundTrip(request)
	}
}

// IsCloudflareChallengeResponse checks whether upstream responded with a Cloudflare managed challenge.
func IsCloudflareChallengeResponse(resp *http.Response) bool {
	return resp != nil && strings.EqualFold(strings.TrimSpace(resp.Header.Get("Cf-Mitigated")), "challenge")
}

type OrganizationProbeResult struct {
	PrimaryOrgID   string
	PrimaryOrgName string
	KnownOrgIDs    []string
	SetCookies     []*http.Cookie
}

// VerifySessionKey validates a Claude SessionKey against upstream /api/organizations
// and returns the bound organization UUIDs.
func VerifySessionKey(ctx context.Context, pool *ClientPool, baseURL, sessionKey string) (OrganizationProbeResult, error) {
	scope := AccountScopeHash(sessionKey)
	client := pool.Get(scope)
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	target := strings.TrimRight(baseURL, "/") + "/api/organizations"
	resp, err := client.R().
		SetContext(probeCtx).
		DisableAutoReadResponse().
		SetHeader("Accept", "application/json, text/plain, */*").
		SetHeader("Origin", baseURL).
		SetHeader("Referer", strings.TrimRight(baseURL, "/")+"/").
		SetHeader("anthropic-client-platform", "web_claude_ai").
		SetHeader("Cookie", "sessionKey="+sessionKey).
		Send(http.MethodGet, target)
	if err != nil {
		return OrganizationProbeResult{}, fmt.Errorf("无法连接 Claude，请检查网络或代理设置: %w", err)
	}
	if resp == nil || resp.Response == nil {
		return OrganizationProbeResult{}, errors.New("无法连接 Claude，上游未返回响应。")
	}
	rawResp := resp.Response
	if err := DecompressResponseBody(rawResp); err != nil {
		_ = rawResp.Body.Close()
		return OrganizationProbeResult{}, err
	}
	defer rawResp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(rawResp.Body, 4<<20))
	if readErr != nil {
		return OrganizationProbeResult{}, fmt.Errorf("读取 Claude 组织信息失败: %w", readErr)
	}
	if IsCloudflareChallengeResponse(rawResp) {
		return OrganizationProbeResult{}, ErrCloudflareChallenge
	}
	if rawResp.StatusCode == http.StatusUnauthorized || rawResp.StatusCode == http.StatusForbidden {
		return OrganizationProbeResult{}, ErrSessionKeyUnauthorized
	}
	if rawResp.StatusCode < 200 || rawResp.StatusCode >= 300 {
		return OrganizationProbeResult{}, fmt.Errorf("Claude 验证返回异常状态 (%d)。", rawResp.StatusCode)
	}

	type orgItem struct {
		UUID         string   `json:"uuid"`
		Name         string   `json:"name"`
		Capabilities []string `json:"capabilities"`
	}
	var orgs []orgItem
	if err := json.Unmarshal(body, &orgs); err != nil {
		return OrganizationProbeResult{}, fmt.Errorf("解析 Claude 组织信息失败: %w", err)
	}

	var result OrganizationProbeResult
	result.SetCookies = rawResp.Cookies()
	for _, org := range orgs {
		id := strings.TrimSpace(org.UUID)
		if id == "" {
			continue
		}
		result.KnownOrgIDs = append(result.KnownOrgIDs, id)
		hasChat := false
		for _, capName := range org.Capabilities {
			if strings.Contains(strings.ToLower(capName), "chat") {
				hasChat = true
				break
			}
		}
		if result.PrimaryOrgID == "" || (hasChat && result.PrimaryOrgName == "") {
			result.PrimaryOrgID = id
			result.PrimaryOrgName = strings.TrimSpace(org.Name)
		}
	}
	if result.PrimaryOrgID == "" {
		return OrganizationProbeResult{}, ErrNoOrganizationFound
	}
	return result, nil
}

// DecompressResponseBody transparently unwraps Content-Encoding when still present on resp.
func DecompressResponseBody(resp *http.Response) error {
	if resp == nil || resp.Body == nil {
		return nil
	}
	encoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if encoding == "" || encoding == "identity" {
		return nil
	}
	orig := resp.Body
	var reader io.Reader
	var closer func() error
	switch encoding {
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(orig)
		if err != nil {
			return err
		}
		reader = gz
		closer = func() error {
			_ = gz.Close()
			return orig.Close()
		}
	case "br":
		reader = brotli.NewReader(orig)
		closer = orig.Close
	case "zstd":
		zr, err := zstd.NewReader(orig)
		if err != nil {
			return err
		}
		reader = zr
		closer = func() error {
			zr.Close()
			return orig.Close()
		}
	case "deflate":
		fr := flate.NewReader(orig)
		reader = fr
		closer = func() error {
			_ = fr.Close()
			return orig.Close()
		}
	default:
		return nil
	}
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	resp.Body = &compositeReadCloser{Reader: reader, closeFn: closer}
	return nil
}

type compositeReadCloser struct {
	io.Reader
	closeFn func() error
}

func (c *compositeReadCloser) Close() error {
	if c.closeFn != nil {
		return c.closeFn()
	}
	return nil
}

// CachedAsset stores a rewritten immutable static resource in RAM.
type CachedAsset struct {
	StatusCode   int
	ContentType  string
	CacheControl string
	CSP          []string
	Body         []byte
	ExpiresAt    time.Time
}

type assetLRUItem struct {
	key   string
	value CachedAsset
}

// AssetCache is a bounded in-memory LRU + singleflight cache for public CDN bundles.
type AssetCache struct {
	mu         sync.Mutex
	entries    map[string]*list.Element
	lru        *list.List
	totalBytes int
	flights    singleflight.Group
}

func NewAssetCache() *AssetCache {
	return &AssetCache{
		entries: make(map[string]*list.Element),
		lru:     list.New(),
	}
}

func (c *AssetCache) Get(key string) (CachedAsset, bool) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	elem, ok := c.entries[key]
	if !ok {
		return CachedAsset{}, false
	}
	item := elem.Value.(*assetLRUItem)
	if now.After(item.value.ExpiresAt) {
		c.removeLocked(elem)
		return CachedAsset{}, false
	}
	c.lru.MoveToFront(elem)
	return item.value, true
}

func (c *AssetCache) Put(key string, asset CachedAsset) {
	size := len(asset.Body)
	if size == 0 || size > assetCacheMaxEntryBytes {
		return
	}
	if asset.ExpiresAt.IsZero() {
		asset.ExpiresAt = time.Now().Add(assetCacheTTL)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.entries[key]; ok {
		c.removeLocked(existing)
	}
	for c.totalBytes+size > assetCacheMaxBytes && c.lru.Len() > 0 {
		c.removeLocked(c.lru.Back())
	}
	item := &assetLRUItem{key: key, value: asset}
	elem := c.lru.PushFront(item)
	c.entries[key] = elem
	c.totalBytes += size
}

func (c *AssetCache) Do(key string, fn func() (CachedAsset, error)) (CachedAsset, error) {
	if cached, ok := c.Get(key); ok {
		return cached, nil
	}
	val, err, _ := c.flights.Do(key, func() (any, error) {
		if cached, ok := c.Get(key); ok {
			return cached, nil
		}
		fetched, fetchErr := fn()
		if fetchErr != nil {
			return CachedAsset{}, fetchErr
		}
		if fetched.StatusCode == http.StatusOK {
			c.Put(key, fetched)
		}
		return fetched, nil
	})
	if err != nil {
		return CachedAsset{}, err
	}
	return val.(CachedAsset), nil
}

func (c *AssetCache) removeLocked(elem *list.Element) {
	if elem == nil {
		return
	}
	c.lru.Remove(elem)
	item := elem.Value.(*assetLRUItem)
	delete(c.entries, item.key)
	c.totalBytes -= len(item.value.Body)
}
