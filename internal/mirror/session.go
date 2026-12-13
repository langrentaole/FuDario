package mirror

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	SessionCookieName = "fudario_session"
	sessionMaxAge     = 30 * 24 * time.Hour
	maxStoredSessions = 64
)

var (
	ErrInvalidSessionKey = errors.New("请输入有效的 SessionKey。")
	sessionKeyPattern    = regexp.MustCompile(`^sk-ant-sid[0-9A-Za-z_-]{20,256}$`)
	uuidLikePattern      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// NormalizeSessionKey extracts and validates a Claude web SessionKey from user input.
// It accepts either a bare "sk-ant-sid..." token or a "sessionKey=sk-ant-sid..." cookie snippet.
func NormalizeSessionKey(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, `"'`)
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return "", ErrInvalidSessionKey
	}
	if strings.Contains(trimmed, "sessionKey=") {
		for _, part := range strings.Split(trimmed, ";") {
			part = strings.TrimSpace(part)
			if after, ok := strings.CutPrefix(part, "sessionKey="); ok {
				trimmed = strings.Trim(strings.TrimSpace(after), `"'`)
				break
			}
		}
	}
	trimmed = strings.TrimRight(trimmed, "; ")
	if !sessionKeyPattern.MatchString(trimmed) {
		return "", ErrInvalidSessionKey
	}
	return trimmed, nil
}

// AccountScopeHash derives a non-reversible per-SessionKey connection/cache scope identifier.
func AccountScopeHash(sessionKey string) string {
	sum := sha256.Sum256([]byte(sessionKey))
	return hex.EncodeToString(sum[:12])
}

// Session holds the server-side state bound to an opaque browser session cookie.
type Session struct {
	ID              string            `json:"id"`
	SessionKey      string            `json:"sessionKey"`
	AccountScope    string            `json:"accountScope"`
	OrganizationID  string            `json:"organizationId"`
	KnownOrgIDs     []string          `json:"knownOrgIds,omitempty"`
	Organization    string            `json:"organization,omitempty"`
	UpstreamCookies map[string]string `json:"upstreamCookies,omitempty"`
	CreatedAt       time.Time         `json:"createdAt"`
	UpdatedAt       time.Time         `json:"updatedAt"`
}

func (s Session) AllowsOrg(orgID string) bool {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return false
	}
	if strings.EqualFold(s.OrganizationID, orgID) {
		return true
	}
	for _, id := range s.KnownOrgIDs {
		if strings.EqualFold(id, orgID) {
			return true
		}
	}
	return false
}

type persistedSessions struct {
	Sessions []Session `json:"sessions"`
}

// SessionStore manages browser sessions in memory with atomic 0600 disk persistence.
type SessionStore struct {
	mu       sync.RWMutex
	filePath string
	sessions map[string]Session
	now      func() time.Time
}

func NewSessionStore(dataDir string) (*SessionStore, error) {
	store := &SessionStore{
		sessions: make(map[string]Session),
		now:      time.Now,
	}
	if strings.TrimSpace(dataDir) != "" {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, fmt.Errorf("create data dir: %w", err)
		}
		store.filePath = filepath.Join(dataDir, "sessions.json")
		if err := store.load(); err != nil {
			return nil, err
		}
	}
	return store, nil
}

func (s *SessionStore) load() error {
	if s.filePath == "" {
		return nil
	}
	data, err := os.ReadFile(s.filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read sessions file: %w", err)
	}
	var payload persistedSessions
	if err := json.Unmarshal(data, &payload); err != nil {
		// Corrupted local session cache should not prevent startup; reset cleanly.
		return nil
	}
	cutoff := s.now().Add(-sessionMaxAge)
	for _, sess := range payload.Sessions {
		if sess.ID == "" || sess.SessionKey == "" || sess.UpdatedAt.Before(cutoff) {
			continue
		}
		if sess.AccountScope == "" {
			sess.AccountScope = AccountScopeHash(sess.SessionKey)
		}
		s.sessions[sess.ID] = sess
	}
	return nil
}

func (s *SessionStore) saveLocked() error {
	if s.filePath == "" {
		return nil
	}
	list := make([]Session, 0, len(s.sessions))
	cutoff := s.now().Add(-sessionMaxAge)
	for id, sess := range s.sessions {
		if sess.UpdatedAt.Before(cutoff) {
			delete(s.sessions, id)
			continue
		}
		list = append(list, sess)
	}
	payload, err := json.MarshalIndent(persistedSessions{Sessions: list}, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := fmt.Sprintf("%s.%d.tmp", s.filePath, time.Now().UnixNano())
	if err := os.WriteFile(tmpPath, payload, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, s.filePath)
}

func generateSessionToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// CreateOrReplace issues a fresh browser session ID and atomically retires prevID if present.
func (s *SessionStore) CreateOrReplace(prevID string, input Session) (Session, error) {
	token, err := generateSessionToken()
	if err != nil {
		return Session{}, err
	}
	now := s.now()
	input.ID = token
	input.AccountScope = AccountScopeHash(input.SessionKey)
	input.CreatedAt = now
	input.UpdatedAt = now
	if input.UpstreamCookies == nil {
		input.UpstreamCookies = make(map[string]string)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if prevID != "" {
		delete(s.sessions, prevID)
	}
	if len(s.sessions) >= maxStoredSessions {
		var oldestID string
		var oldestTime time.Time
		for id, cur := range s.sessions {
			if oldestID == "" || cur.UpdatedAt.Before(oldestTime) {
				oldestID = id
				oldestTime = cur.UpdatedAt
			}
		}
		if oldestID != "" {
			delete(s.sessions, oldestID)
		}
	}
	s.sessions[token] = input
	_ = s.saveLocked()
	return cloneSession(input), nil
}

func (s *SessionStore) Get(id string) (Session, bool) {
	if strings.TrimSpace(id) == "" {
		return Session{}, false
	}
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return Session{}, false
	}
	if sess.UpdatedAt.Before(s.now().Add(-sessionMaxAge)) {
		s.Delete(id)
		return Session{}, false
	}
	return cloneSession(sess), true
}

func (s *SessionStore) Delete(id string) {
	if strings.TrimSpace(id) == "" {
		return
	}
	s.mu.Lock()
	_, existed := s.sessions[id]
	delete(s.sessions, id)
	if existed {
		_ = s.saveLocked()
	}
	s.mu.Unlock()
}

// AbsorbUpstreamCookies captures safe session/Cloudflare sticky cookies from upstream Set-Cookie headers
// without ever forwarding upstream Set-Cookie headers to the local browser.
func (s *SessionStore) AbsorbUpstreamCookies(id string, cookies []*http.Cookie) (activeOrgChanged string) {
	if id == "" || len(cookies) == 0 {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return ""
	}
	if sess.UpstreamCookies == nil {
		sess.UpstreamCookies = make(map[string]string)
	}
	dirty := false
	for _, ck := range cookies {
		if ck == nil {
			continue
		}
		name := strings.TrimSpace(ck.Name)
		val := strings.TrimSpace(ck.Value)
		expired := ck.MaxAge < 0 || (!ck.Expires.IsZero() && ck.Expires.Before(s.now()))
		switch name {
		case "sessionKey":
			if !expired {
				if normalized, err := NormalizeSessionKey(val); err == nil && normalized != sess.SessionKey {
					sess.SessionKey = normalized
					sess.AccountScope = AccountScopeHash(normalized)
					dirty = true
				}
			}
		case "lastActiveOrg":
			if !expired && uuidLikePattern.MatchString(val) && (len(sess.KnownOrgIDs) == 0 || sess.AllowsOrg(val)) && val != sess.OrganizationID {
				sess.OrganizationID = val
				activeOrgChanged = val
				dirty = true
			}
		case "__cf_bm", "_cfuvid", "cf_clearance", "routingHint", "activitySessionId", "CH-prefers-color-scheme":
			if expired || val == "" {
				if _, exists := sess.UpstreamCookies[name]; exists {
					delete(sess.UpstreamCookies, name)
					dirty = true
				}
			} else if sess.UpstreamCookies[name] != val {
				sess.UpstreamCookies[name] = val
				dirty = true
			}
		}
	}
	if dirty {
		sess.UpdatedAt = s.now()
		s.sessions[id] = sess
		_ = s.saveLocked()
	}
	return activeOrgChanged
}

func cloneSession(in Session) Session {
	out := in
	if len(in.KnownOrgIDs) > 0 {
		out.KnownOrgIDs = append([]string(nil), in.KnownOrgIDs...)
	}
	if len(in.UpstreamCookies) > 0 {
		out.UpstreamCookies = make(map[string]string, len(in.UpstreamCookies))
		for k, v := range in.UpstreamCookies {
			out.UpstreamCookies[k] = v
		}
	}
	return out
}
