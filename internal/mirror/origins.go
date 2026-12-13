package mirror

import (
	"bytes"
	"net/url"
	"regexp"
	"strings"
)

const (
	ClaudeStaticPrefix      = "/claude-live-cdn-r2/"
	ClaudePrevStaticPrefix  = "/claude-live-cdn/"
	ClaudeLegacyStaticPfx   = "/claude-cdn/"
	ClaudeUserContentPrefix = "/claude-user-content/"

	jsIdentifier = `[A-Za-z_$][A-Za-z0-9_$]*`
)

var (
	claudeOriginPattern = regexp.MustCompile(`(?:https|wss):(?:/|\\/){2}(?:(?:assets-proxy|s-cdn)\.anthropic\.com|(?:www\.)?claude(?:usercontent\.com|\.ai))(?:\\/|[/#?"'\s;,)\]` + "\x60" + `}>]|\\?["']|$)`)

	claudeArtifactHostMapPattern = regexp.MustCompile(`(\{"preview\.claude\.ai"\s*:\s*"claude\.ai"\s*,\s*"preview\.claude\.com"\s*:\s*"claude\.com")(\})`)
	claudeCodeArtifactURLPattern = regexp.MustCompile("`https://\\$\\{(" + jsIdentifier + ")\\}/code/artifact/")
	claudeHTTPSHostCheckPattern  = regexp.MustCompile(`(` + jsIdentifier + `)\.protocol==="https:"&&!(` + jsIdentifier + `)\.username&&!(` + jsIdentifier + `)\.password`)

	claudePreviewOriginCall    = regexp.MustCompile(`(\{\s*[^{}]{0,256}\biframeSrc\s*:\s*(?:` + "`[^`]+`" + `|[^,}]+)\s*,\s*allowedOrigin\s*:\s*)(` + jsIdentifier + `)(\s*,\s*(?:countsAsRendererFrame\s*:\s*[^,}]+\s*,\s*)?getFile\s*:)`)
	claudeArtifactOriginCall   = regexp.MustCompile(`(\(\{\s*iframeRef\s*:\s*` + jsIdentifier + `\s*,\s*allowedOrigin\s*:\s*)(` + jsIdentifier + `)(\s*,\s*onCapabilityAction\s*:)`)
	claudeNewSandboxOriginCall = regexp.MustCompile(`(\bnew\s+` + jsIdentifier + `\s*\(\{\s*(?:iframe|iframeRef)\b[^,}=]*,\s*allowedOrigin\s*:\s*)(` + jsIdentifier + `)(\s*[,}])`)
	claudeAllowedOriginAssign  = regexp.MustCompile(`([,{;]\s*this\.iframe\s*=\s*` + jsIdentifier + `[^{}]{0,120}[,;]\s*this\.allowedOrigin\s*=\s*)(` + jsIdentifier + `)(\s*[,;]\s*this\.opaqueFrame\s*=)`)
	claudeOptionsOriginAssign  = regexp.MustCompile(`([,{;]\s*this\.options\s*=\s*)(` + jsIdentifier + `)(\s*,\s*this\.iframe\s*=)`)
)

// RewriteOrigins rewrites official claude.ai, assets-proxy.anthropic.com, and
// claudeusercontent.com absolute origins (both raw and JSON-escaped) to publicOrigin.
func RewriteOrigins(body []byte, publicOrigin string) []byte {
	publicOrigin = strings.TrimRight(strings.TrimSpace(publicOrigin), "/")
	if publicOrigin == "" || len(body) == 0 {
		return body
	}
	if !bytes.Contains(body, []byte("claude.ai")) &&
		!bytes.Contains(body, []byte("assets-proxy.anthropic.com")) &&
		!bytes.Contains(body, []byte("s-cdn.anthropic.com")) &&
		!bytes.Contains(body, []byte("claudeusercontent.com")) {
		return body
	}
	return rewriteOriginsInternal(body, publicOrigin, strings.TrimSuffix(ClaudeStaticPrefix, "/"), strings.TrimSuffix(ClaudeUserContentPrefix, "/"), false)
}

// RewriteUserContentOrigins rewrites only claudeusercontent.com origins to publicOrigin + "/claude-user-content".
func RewriteUserContentOrigins(body []byte, publicOrigin string) []byte {
	publicOrigin = strings.TrimRight(strings.TrimSpace(publicOrigin), "/")
	if publicOrigin == "" || len(body) == 0 || !bytes.Contains(body, []byte("claudeusercontent.com")) {
		return body
	}
	return rewriteOriginsInternal(body, publicOrigin, "", strings.TrimSuffix(ClaudeUserContentPrefix, "/"), true)
}

func rewriteOriginsInternal(body []byte, public, staticPrefix, contentPrefix string, onlyUserContent bool) []byte {
	return claudeOriginPattern.ReplaceAllFunc(body, func(match []byte) []byte {
		raw := string(match)
		escaped := strings.Contains(raw, `:\/`)
		normalized := strings.ReplaceAll(raw, `\/`, "/")
		scheme, rest, _ := strings.Cut(normalized, "://")
		end := strings.IndexAny(rest, "/#?\"' \t\r\n\\`;,)]}>")
		if end < 0 {
			end = len(rest)
		}
		if onlyUserContent && !strings.HasSuffix(rest[:end], "claudeusercontent.com") {
			return match
		}
		base := public
		switch rest[:end] {
		case "assets-proxy.anthropic.com":
			base += staticPrefix
		case "s-cdn.anthropic.com":
			base += "/_fudario/pixel"
		case "claudeusercontent.com", "www.claudeusercontent.com":
			base += contentPrefix
		}
		if scheme == "wss" {
			base = strings.NewReplacer("https://", "wss://", "http://", "ws://").Replace(base)
		}
		if escaped {
			base = strings.ReplaceAll(base, "/", `\/`)
		}
		pos := strings.Index(raw, rest[:end]) + end
		return []byte(base + raw[pos:])
	})
}

// RewriteClaudeAssetBody rewrites static bundle origins and patches Claude's
// postMessage allowedOrigin checks so same-origin /claude-user-content iframes complete handshake.
func RewriteClaudeAssetBody(body []byte, publicOrigin, contentType string) []byte {
	rewritten := RewriteOrigins(body, publicOrigin)
	mediaType, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	switch strings.TrimSpace(mediaType) {
	case "application/javascript", "text/javascript", "application/x-javascript", "application/ecmascript", "text/ecmascript":
		if bytes.Contains(rewritten, []byte(`"preview.claude.ai"`)) {
			rewritten = claudeArtifactHostMapPattern.ReplaceAll(rewritten, []byte(`${1},[window.location.host]:window.location.host${2}`))
		}
		if bytes.Contains(rewritten, []byte(`/code/artifact/`)) {
			rewritten = claudeCodeArtifactURLPattern.ReplaceAll(rewritten, []byte("`${window.location.origin}/code/artifact/"))
		}
		if bytes.Contains(rewritten, []byte(`.protocol==="https:"`)) {
			rewritten = claudeHTTPSHostCheckPattern.ReplaceAllFunc(rewritten, func(match []byte) []byte {
				sub := claudeHTTPSHostCheckPattern.FindSubmatch(match)
				if len(sub) != 4 || !bytes.Equal(sub[1], sub[2]) || !bytes.Equal(sub[2], sub[3]) {
					return match
				}
				id := string(sub[1])
				return []byte(`(` + id + `.protocol==="https:"||` + id + `.origin===window.location.origin)&&!` + id + `.username&&!` + id + `.password`)
			})
		}
	}
	return patchAllowedOriginBridge(rewritten, publicOrigin, contentType)
}

func patchAllowedOriginBridge(body []byte, publicOrigin, contentType string) []byte {
	rewritten := RewriteUserContentOrigins(body, publicOrigin)
	mediaType, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	switch strings.TrimSpace(mediaType) {
	case "application/javascript", "text/javascript", "application/x-javascript", "application/ecmascript", "text/ecmascript":
	default:
		return rewritten
	}
	if !bytes.Contains(rewritten, []byte("allowedOrigin")) {
		return rewritten
	}
	const originValue = `${1}(typeof ${2}===typeof window.location.origin&&${2}.startsWith(window.location.origin)&&/^[/]claude-user-content(?:[/]|$)/.test(${2}.slice(window.location.origin.length))?window.location.origin:${2})${3}`
	for _, pattern := range []*regexp.Regexp{claudePreviewOriginCall, claudeArtifactOriginCall, claudeNewSandboxOriginCall, claudeAllowedOriginAssign} {
		rewritten = pattern.ReplaceAll(rewritten, []byte(originValue))
	}
	const optionsOriginValue = `${1}(${2}&&typeof ${2}.allowedOrigin===typeof window.location.origin&&${2}.allowedOrigin.startsWith(window.location.origin)&&/^[/]claude-user-content(?:[/]|$)/.test(${2}.allowedOrigin.slice(window.location.origin.length))?Object.assign({},${2},{allowedOrigin:window.location.origin}):${2})${3}`
	return claudeOptionsOriginAssign.ReplaceAll(rewritten, []byte(optionsOriginValue))
}

// RewriteUserContentBody rewrites the www.claudeusercontent.com Artifact/file-preview runtime
// so all Next.js root sub-paths stay scoped under /claude-user-content/ and parent origin checks pass.
func RewriteUserContentBody(body []byte, publicOrigin, contentType string) []byte {
	publicOrigin = strings.TrimRight(strings.TrimSpace(publicOrigin), "/")
	if publicOrigin == "" {
		return body
	}
	rewritten := body
	for _, prefix := range []string{"/_next/", "/manifest.json", "/libs/", "/api/", "/images/", "/charts/", "/edge-api/", "/s2/"} {
		for _, quote := range []string{`"`, `'`, "`"} {
			rewritten = bytes.ReplaceAll(rewritten, []byte(quote+prefix), []byte(quote+ClaudeUserContentPrefix+strings.TrimPrefix(prefix, "/")))
		}
	}
	rewritten = patchAllowedOriginBridge(rewritten, publicOrigin, contentType)
	escapedMarker := []byte(`\"allowedParentOrigins\":[`)
	escapedValue := []byte(`\"allowedParentOrigins\":[\"` + publicOrigin + `\",`)
	rewritten = bytes.ReplaceAll(rewritten, escapedMarker, escapedValue)
	plainMarker := []byte(`"allowedParentOrigins":[`)
	plainValue := []byte(`"allowedParentOrigins":["` + publicOrigin + `",`)
	return bytes.ReplaceAll(rewritten, plainMarker, plainValue)
}

// RewriteCSP adapts upstream Content-Security-Policy headers for local HTTP/HTTPS same-origin serving.
func RewriteCSP(policy, publicOrigin string, isUserContent bool) string {
	publicOrigin = strings.TrimRight(strings.TrimSpace(publicOrigin), "/")
	parsed, _ := url.Parse(publicOrigin)
	isHTTP := parsed != nil && strings.EqualFold(parsed.Scheme, "http")

	if !isUserContent {
		rewritten := string(RewriteOrigins([]byte(policy), publicOrigin))
		rawDirectives := strings.Split(rewritten, ";")
		directives := make([]string, 0, len(rawDirectives))
		for _, directive := range rawDirectives {
			trimmed := strings.TrimSpace(directive)
			fields := strings.Fields(trimmed)
			if len(fields) == 0 {
				continue
			}
			if isHTTP && (strings.EqualFold(fields[0], "upgrade-insecure-requests") || strings.EqualFold(fields[0], "block-all-mixed-content")) {
				continue
			}
			directives = append(directives, trimmed)
		}
		return strings.Join(directives, "; ")
	}

	prefix := strings.TrimSuffix(ClaudeUserContentPrefix, "/")
	rawDirectives := strings.Split(policy, ";")
	directives := make([]string, 0, len(rawDirectives)+1)
	hasFrameAncestors := false
	for _, directive := range rawDirectives {
		trimmed := strings.TrimSpace(directive)
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		if isHTTP && (strings.EqualFold(fields[0], "upgrade-insecure-requests") || strings.EqualFold(fields[0], "block-all-mixed-content")) {
			continue
		}
		if strings.EqualFold(fields[0], "frame-ancestors") {
			directives = append(directives, "frame-ancestors 'self'")
			hasFrameAncestors = true
			continue
		}
		if strings.EqualFold(fields[0], "report-uri") {
			directives = append(directives, trimmed)
			continue
		}
		for i := 1; i < len(fields); i++ {
			rest, matched := cutClaudeUserContentOrigin(fields[i])
			if !matched {
				continue
			}
			if rest == "" || publicOrigin == "" {
				fields[i] = "'self'"
			} else {
				fields[i] = publicOrigin + prefix + rest
			}
		}
		directives = append(directives, strings.Join(fields, " "))
	}
	if !hasFrameAncestors {
		directives = append(directives, "frame-ancestors 'self'")
	}
	return strings.Join(directives, "; ")
}

func cutClaudeUserContentOrigin(token string) (string, bool) {
	scheme, rest, ok := strings.Cut(token, "://")
	if !ok || !strings.EqualFold(scheme, "https") {
		return "", false
	}
	host, path, hasPath := strings.Cut(rest, "/")
	host = strings.TrimSuffix(host, ":443")
	if !strings.EqualFold(host, "www.claudeusercontent.com") && !strings.EqualFold(host, "claudeusercontent.com") {
		return "", false
	}
	if hasPath {
		return "/" + path, true
	}
	return "", true
}

// StripIonVisitorHeadAttrs removes Cloudflare Ion's data-ion-no-sidebar attribute
// strictly from the opening <head> tag so signed-in pages never render blank.
func StripIonVisitorHeadAttrs(html []byte) []byte {
	start, ok := findHeadStartTag(html)
	if !ok {
		return html
	}
	type span struct{ from, to int }
	var drop []span
	i := start + len("<head")
	for {
		wsStart := i
		for i < len(html) && isHTMLSpace(html[i]) {
			i++
		}
		if i >= len(html) {
			return html
		}
		if html[i] == '>' {
			break
		}
		if html[i] == '/' {
			i++
			continue
		}
		nameStart := i
		for i < len(html) && !isHTMLSpace(html[i]) && html[i] != '/' && html[i] != '>' && (html[i] != '=' || i == nameStart) {
			i++
		}
		name := html[nameStart:i]
		j := i
		for j < len(html) && isHTMLSpace(html[j]) {
			j++
		}
		if j < len(html) && html[j] == '=' {
			j++
			for j < len(html) && isHTMLSpace(html[j]) {
				j++
			}
			if j >= len(html) {
				return html
			}
			if q := html[j]; q == '"' || q == '\'' {
				closeRel := bytes.IndexByte(html[j+1:], q)
				if closeRel < 0 {
					return html
				}
				j += closeRel + 2
			} else {
				for j < len(html) && !isHTMLSpace(html[j]) && html[j] != '>' {
					j++
				}
			}
			i = j
		}
		if bytes.EqualFold(name, []byte("data-ion-no-sidebar")) {
			drop = append(drop, span{wsStart, i})
		}
	}
	if len(drop) == 0 {
		return html
	}
	out := make([]byte, 0, len(html))
	prev := 0
	for _, d := range drop {
		out = append(out, html[prev:d.from]...)
		prev = d.to
	}
	return append(out, html[prev:]...)
}

func findHeadStartTag(html []byte) (int, bool) {
	const preamble = 64 << 10
	limit := len(html)
	if limit > preamble {
		limit = preamble
	}
	for i := 0; i+5 < limit; i++ {
		if html[i] != '<' || !bytes.EqualFold(html[i+1:i+5], []byte("head")) {
			continue
		}
		if c := html[i+5]; isHTMLSpace(c) || c == '>' || c == '/' {
			return i, true
		}
	}
	return 0, false
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

// IsRewritableContentType reports whether response bytes may contain absolute official origins.
func IsRewritableContentType(contentType string) bool {
	ct := strings.ToLower(contentType)
	return strings.Contains(ct, "text/html") ||
		strings.Contains(ct, "text/css") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "ecmascript") ||
		strings.Contains(ct, "application/json") ||
		strings.Contains(ct, "text/x-component")
}
