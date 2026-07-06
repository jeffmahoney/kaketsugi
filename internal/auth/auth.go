// Package auth provides Authentik OIDC integration for the Kaketsugi pipeline.
// It implements two authentication tiers:
//   - Standard: daily login via OIDC Device Authorization Grant. Covers
//     read-only and low-privilege operations.
//   - Elevated: step-up authentication requiring FIDO2/WebAuthn hardware
//     token. 45-minute window. Required for write operations (submit, approve, etc.).
//
// Authentication flows use golang.org/x/oauth2 for the device grant and
// github.com/coreos/go-oidc/v3 for provider discovery and token verification.
package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/renameio/v2"
	"golang.org/x/oauth2"
)

// Tier represents an authentication tier.
type Tier string

const (
	TierStandard Tier = "standard"
	TierElevated Tier = "elevated"
)

// Config holds Authentik OIDC configuration.
type Config struct {
	// IssuerURL is the Authentik OIDC issuer URL.
	// e.g., "https://auth.suse.internal/application/o/kaketsugi/"
	IssuerURL string

	// StandardClientID is the OAuth2 client ID for standard-tier auth.
	StandardClientID string

	// ElevatedClientID is the OAuth2 client ID for elevated-tier auth.
	// This application entry in Authentik requires a FIDO2/WebAuthn stage.
	ElevatedClientID string

	// Scopes are the requested OIDC scopes. Should include "openid",
	// "profile", "email", and a groups claim scope.
	Scopes []string

	// ElevatedACR is the Authentication Context Class Reference value
	// expected in elevated tokens. Must match Authentik's flow configuration.
	ElevatedACR string

	// ElevatedTTL is the lifetime of an elevated session. Default: 45 minutes.
	ElevatedTTL time.Duration

	// CredentialPath is the path to store tokens. Default: ~/.config/kkt/credentials.
	CredentialPath string
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	home, _ := os.UserHomeDir()
	return Config{
		Scopes:         []string{"openid", "profile", "email", "groups"},
		ElevatedACR:    "urn:authentik:acr:fido2",
		ElevatedTTL:    45 * time.Minute,
		CredentialPath: filepath.Join(home, ".config", "kkt", "credentials"),
	}
}

// StoredCredentials holds persisted tokens for both tiers.
type StoredCredentials struct {
	StandardToken  *oauth2.Token `json:"standard_token,omitempty"`
	ElevatedToken  *oauth2.Token `json:"elevated_token,omitempty"`
	ElevatedExpiry time.Time     `json:"elevated_expiry,omitempty"`
	IDTokenRaw     string        `json:"id_token_raw,omitempty"`
}

// Client manages authentication state for the kkt CLI.
type Client struct {
	config        Config
	provider      *oidc.Provider
	verifier      *oidc.IDTokenVerifier
	standardOAuth *oauth2.Config
	elevatedOAuth *oauth2.Config
	creds         *StoredCredentials
}

// NewClient creates a new auth Client. It discovers the OIDC provider
// configuration from the issuer URL.
func NewClient(ctx context.Context, cfg Config) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidc provider discovery: %w", err)
	}

	verifier := provider.Verifier(&oidc.Config{
		ClientID: cfg.StandardClientID,
	})

	// Build oauth2 configs for each tier, using the endpoints discovered
	// from the OIDC provider.
	endpoint := provider.Endpoint()

	standardOAuth := &oauth2.Config{
		ClientID: cfg.StandardClientID,
		Endpoint: endpoint,
		Scopes:   cfg.Scopes,
	}

	elevatedOAuth := &oauth2.Config{
		ClientID: cfg.ElevatedClientID,
		Endpoint: endpoint,
		Scopes:   cfg.Scopes,
	}

	client := &Client{
		config:        cfg,
		provider:      provider,
		verifier:      verifier,
		standardOAuth: standardOAuth,
		elevatedOAuth: elevatedOAuth,
	}

	// Attempt to load existing credentials.
	client.creds, _ = client.loadCredentials()
	if client.creds == nil {
		client.creds = &StoredCredentials{}
	}

	return client, nil
}

// LoginStandard initiates the OIDC Device Authorization Grant flow for
// standard-tier authentication. Returns the device auth response (including
// the URL and code to show the user) and a channel that receives the result
// when the user completes authentication.
func (c *Client) LoginStandard(ctx context.Context) (*oauth2.DeviceAuthResponse, <-chan *LoginResult, error) {
	return c.deviceFlow(ctx, c.standardOAuth, TierStandard)
}

// LoginElevated initiates the OIDC Device Authorization Grant flow for
// elevated-tier authentication. The Authentik flow for this client ID
// requires a FIDO2/WebAuthn authentication stage.
func (c *Client) LoginElevated(ctx context.Context) (*oauth2.DeviceAuthResponse, <-chan *LoginResult, error) {
	return c.deviceFlow(ctx, c.elevatedOAuth, TierElevated)
}

// LoginResult is the outcome of a device flow login.
type LoginResult struct {
	Token *oauth2.Token
	Err   error
}

func (c *Client) deviceFlow(ctx context.Context, oauthCfg *oauth2.Config, tier Tier) (*oauth2.DeviceAuthResponse, <-chan *LoginResult, error) {
	// Initiate device authorization.
	da, err := oauthCfg.DeviceAuth(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("device auth: %w", err)
	}

	// Poll for token in background. oauth2.Config.DeviceAccessToken handles
	// the polling interval, slow_down, authorization_pending, and expiry.
	resultCh := make(chan *LoginResult, 1)
	go func() {
		defer close(resultCh)

		token, err := oauthCfg.DeviceAccessToken(ctx, da)
		if err != nil {
			resultCh <- &LoginResult{Err: fmt.Errorf("device token exchange: %w", err)}
			return
		}

		// Persist credentials.
		switch tier {
		case TierStandard:
			c.creds.StandardToken = token
			// Extract the raw ID token if present.
			if raw, ok := token.Extra("id_token").(string); ok {
				c.creds.IDTokenRaw = raw
			}
		case TierElevated:
			c.creds.ElevatedToken = token
			c.creds.ElevatedExpiry = time.Now().Add(c.config.ElevatedTTL)
		}
		if err := c.saveCredentials(); err != nil {
			resultCh <- &LoginResult{Err: fmt.Errorf("save credentials: %w", err)}
			return
		}

		resultCh <- &LoginResult{Token: token}
	}()

	return da, resultCh, nil
}

// HasValidStandardToken returns true if a non-expired standard token exists.
func (c *Client) HasValidStandardToken() bool {
	return c.creds.StandardToken != nil && c.creds.StandardToken.Valid()
}

// HasValidElevatedToken returns true if a non-expired elevated token exists
// and is within the elevated TTL window.
func (c *Client) HasValidElevatedToken() bool {
	return c.creds.ElevatedToken != nil &&
		c.creds.ElevatedToken.Valid() &&
		time.Now().Before(c.creds.ElevatedExpiry)
}

// StandardToken returns the current standard-tier access token, or an error
// if not authenticated.
func (c *Client) StandardToken() (string, error) {
	if !c.HasValidStandardToken() {
		return "", fmt.Errorf("not authenticated; run 'kkt login'")
	}
	return c.creds.StandardToken.AccessToken, nil
}

// ElevatedToken returns the current elevated-tier access token, or an error
// if not authenticated at the elevated level.
func (c *Client) ElevatedToken() (string, error) {
	if !c.HasValidElevatedToken() {
		return "", fmt.Errorf("elevated session required; run 'kkt elevate' and tap your hardware key")
	}
	return c.creds.ElevatedToken.AccessToken, nil
}

// TokenSource returns an oauth2.TokenSource that automatically refreshes
// the standard token. Useful for long-running API clients.
func (c *Client) TokenSource(ctx context.Context) oauth2.TokenSource {
	return c.standardOAuth.TokenSource(ctx, c.creds.StandardToken)
}

// UserIdentity returns the authenticated user's identity from the ID token.
func (c *Client) UserIdentity(ctx context.Context) (*UserInfo, error) {
	if c.creds.IDTokenRaw == "" {
		return nil, fmt.Errorf("no ID token available")
	}

	idToken, err := c.verifier.Verify(ctx, c.creds.IDTokenRaw)
	if err != nil {
		return nil, fmt.Errorf("verify ID token: %w", err)
	}

	var info UserInfo
	if err := idToken.Claims(&info); err != nil {
		return nil, fmt.Errorf("parse claims: %w", err)
	}
	return &info, nil
}

// UserInfo holds identity claims from the OIDC ID token.
type UserInfo struct {
	Subject  string   `json:"sub"`
	Email    string   `json:"email"`
	Name     string   `json:"name"`
	Username string   `json:"preferred_username"`
	Groups   []string `json:"groups"`
}

// HasRole returns true if the user is a member of the specified group.
func (u *UserInfo) HasRole(role string) bool {
	for _, g := range u.Groups {
		if g == role {
			return true
		}
	}
	return false
}

// Logout revokes tokens and clears stored credentials.
func (c *Client) Logout(ctx context.Context) error {
	// Revoke the refresh token if the provider supports revocation.
	if c.creds.StandardToken != nil && c.creds.StandardToken.RefreshToken != "" {
		// Best-effort revocation. Authentik supports RFC 7009.
		var claims struct {
			RevocationEndpoint string `json:"revocation_endpoint"`
		}
		if err := c.provider.Claims(&claims); err == nil && claims.RevocationEndpoint != "" {
			data := fmt.Sprintf("client_id=%s&token=%s&token_type_hint=refresh_token",
				c.config.StandardClientID, c.creds.StandardToken.RefreshToken)
			resp, err := http.Post(claims.RevocationEndpoint, "application/x-www-form-urlencoded",
				strings.NewReader(data))
			if err == nil {
				_ = resp.Body.Close()
			}
		}
	}

	c.creds = &StoredCredentials{}
	return c.deleteCredentials()
}

// --- Credential persistence ---

func (c *Client) loadCredentials() (*StoredCredentials, error) {
	data, err := os.ReadFile(c.config.CredentialPath)
	if err != nil {
		return nil, err
	}
	var creds StoredCredentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, err
	}
	return &creds, nil
}

func (c *Client) saveCredentials() error {
	dir := filepath.Dir(c.config.CredentialPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(c.creds)
	if err != nil {
		return err
	}
	return renameio.WriteFile(c.config.CredentialPath, data, 0o600)
}

func (c *Client) deleteCredentials() error {
	return os.Remove(c.config.CredentialPath)
}

// --- HTTP middleware for the API server ---

// Role constants matching Authentik group names.
const (
	RoleViewer    = "kkt-viewer"
	RoleDeveloper = "kkt-developer"
	RoleAdmin     = "kkt-admin"
)

// Middleware provides HTTP middleware for the kkt API server.
type Middleware struct {
	verifier *oidc.IDTokenVerifier
	config   Config
}

// NewMiddleware creates authentication middleware for the API server.
func NewMiddleware(ctx context.Context, cfg Config) (*Middleware, error) {
	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidc provider discovery: %w", err)
	}
	verifier := provider.Verifier(&oidc.Config{
		ClientID: cfg.StandardClientID,
	})
	return &Middleware{verifier: verifier, config: cfg}, nil
}

// RequireAuth returns middleware that validates a Bearer token and injects
// UserInfo into the request context.
func (m *Middleware) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenStr := extractBearerToken(r)
		if tokenStr == "" {
			http.Error(w, "missing authorization header", http.StatusUnauthorized)
			return
		}

		idToken, err := m.verifier.Verify(r.Context(), tokenStr)
		if err != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}

		var info UserInfo
		if err := idToken.Claims(&info); err != nil {
			http.Error(w, "invalid token claims", http.StatusUnauthorized)
			return
		}

		ctx := contextWithUser(r.Context(), &info)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireRole returns middleware that checks the user has the specified role.
// Must be used after RequireAuth.
func (m *Middleware) RequireRole(role string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := UserFromContext(r.Context())
		if user == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !user.HasRole(role) {
			http.Error(w, fmt.Sprintf("role %q required", role), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireElevated returns middleware that checks the token carries the elevated
// ACR claim. Must be used after RequireAuth.
func (m *Middleware) RequireElevated(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenStr := extractBearerToken(r)
		if tokenStr == "" {
			http.Error(w, "missing authorization header", http.StatusUnauthorized)
			return
		}

		idToken, err := m.verifier.Verify(r.Context(), tokenStr)
		if err != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}

		var claims struct {
			ACR string `json:"acr"`
		}
		if err := idToken.Claims(&claims); err != nil || claims.ACR != m.config.ElevatedACR {
			http.Error(w, "elevated authentication required; run 'kkt elevate'", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(auth, "Bearer ")
}

// --- Context helpers ---

type contextKey string

const userContextKey contextKey = "kkt-user"

func contextWithUser(ctx context.Context, user *UserInfo) context.Context {
	return context.WithValue(ctx, userContextKey, user)
}

// UserFromContext extracts the authenticated user from the request context.
func UserFromContext(ctx context.Context) *UserInfo {
	user, _ := ctx.Value(userContextKey).(*UserInfo)
	return user
}
