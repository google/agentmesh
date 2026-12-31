// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package credprovider implements outbound credential brokering for Agent Mesh egress
// destinations (static secrets, RFC 8693 OIDC federation with optional Google
// Service Account impersonation, AWS STS AssumeRoleWithWebIdentity with inline
// IAM session policy compilation, and platform metadata identity) as well as
// TaskAuthorizationRule scope/permission/resource narrowing.
package credprovider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"
	lru "github.com/hashicorp/golang-lru/v2"
	"google.golang.org/protobuf/proto"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
)

const (
	defaultGoogleSTSEndpoint            = "https://sts.googleapis.com/v1/token"
	defaultGoogleIAMCredentialsEndpoint = "https://iamcredentials.googleapis.com"
	defaultAWSSTSEndpoint               = "https://sts.amazonaws.com/"
	defaultGCEMetadataTokenEndpoint     = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
	maxAWSSessionPolicyBytes            = 2048
	maxSTSResponseBytes                 = 1 << 20 // 1 MiB
	maxSTSErrorSnippetBytes             = 512
)

func refuseHTTPRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func hardenBrokerHTTPClient(c *http.Client, defaultTimeout time.Duration) *http.Client {
	if c == nil {
		return &http.Client{
			Timeout:       defaultTimeout,
			Transport:     fipsmode.HTTPTransport(nil),
			CheckRedirect: refuseHTTPRedirect,
		}
	}
	cp := *c
	cp.Transport = fipsmode.HTTPTransport(cp.Transport)
	cp.CheckRedirect = refuseHTTPRedirect
	return &cp
}

func truncateErrorBody(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) <= maxSTSErrorSnippetBytes {
		return s
	}
	n := maxSTSErrorSnippetBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "... (truncated)"
}

type callerBiscuitContextKey struct{}
type callerRevocationTagsContextKey struct{}

// CallerRevocationTags binds a cached cloud broker token to the caller's
// peer IDs, targeted subject digests (SHA-256(iss || 0x00 || sub)), Biscuit
// revocation IDs, and hardware key hashes so revocations purge ONLY affected
// entries without dropping co-located tenants.
type CallerRevocationTags struct {
	PeerIDs        []string
	SubjectDigests [][sha256.Size]byte
	BiscuitIDs     []string
	HWKeyHashes    [][sha256.Size]byte
	RootKeyIDs     []uint32
	CachedAt       time.Time
}

// WithCallerRevocationTags attaches revocation identity tags to ctx for
// secondary-indexed cloud broker caching and synchronous revocation purge.
func WithCallerRevocationTags(ctx context.Context, tags CallerRevocationTags) context.Context {
	cloned := CallerRevocationTags{
		PeerIDs:        slices.Clone(tags.PeerIDs),
		SubjectDigests: slices.Clone(tags.SubjectDigests),
		BiscuitIDs:     slices.Clone(tags.BiscuitIDs),
		HWKeyHashes:    slices.Clone(tags.HWKeyHashes),
		RootKeyIDs:     slices.Clone(tags.RootKeyIDs),
		CachedAt:       tags.CachedAt,
	}
	return context.WithValue(ctx, callerRevocationTagsContextKey{}, cloned)
}

type bypassCacheContextKey struct{}

// WithBypassCache marks ctx so cloud credential brokers skip both cache
// lookup and cache storage (used for single-shot tp_declassify requests so
// one-time declassified cloud tokens can never be replayed from broker cache).
func WithBypassCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, bypassCacheContextKey{}, true)
}

// BypassCacheFromContext reports whether ctx requires bypassing broker token caching.
func BypassCacheFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(bypassCacheContextKey{}).(bool)
	return v
}

// CallerRevocationTagsFromContext returns the CallerRevocationTags attached to ctx.
func CallerRevocationTagsFromContext(ctx context.Context) CallerRevocationTags {
	if ctx == nil {
		return CallerRevocationTags{}
	}
	tags, _ := ctx.Value(callerRevocationTagsContextKey{}).(CallerRevocationTags)
	return tags
}

// PurgeableExchanger is implemented by cloud token exchangers that maintain an
// in-memory token cache and support synchronous targeted eviction on revocation
// or hardware-tier downgrade.
type PurgeableExchanger interface {
	PurgeMatching(match func(CallerRevocationTags) bool) int
	PurgeAll()
}

// WithCallerBiscuit attaches a verified caller Biscuit (such as a narrowed
// Task Biscuit or an exchanged Delegated Session Biscuit) to ctx so outbound
// credential brokers key their caches and STS mint requests by the caller's
// exact token.
func WithCallerBiscuit(ctx context.Context, biscuitBytes []byte) context.Context {
	if len(biscuitBytes) == 0 {
		return ctx
	}
	cp := append([]byte(nil), biscuitBytes...)
	return context.WithValue(ctx, callerBiscuitContextKey{}, cp)
}

// CallerBiscuitFromContext returns the caller Biscuit attached to ctx, or nil.
func CallerBiscuitFromContext(ctx context.Context) []byte {
	if ctx == nil {
		return nil
	}
	b, _ := ctx.Value(callerBiscuitContextKey{}).([]byte)
	return b
}

// Exchanger translates a verified Agent Mesh principal and its intersected
// TaskAuthorizationRule chain into a downscoped upstream credential.
type Exchanger interface {
	Exchange(ctx context.Context, principal string, rules []*api.TaskAuthorizationRule) (bearerToken string, expiry time.Time, err error)
}

// BorderJWTMintFunc mints an outbound ES256 border JWT from the Control Plane
// (or a test double) for a destination and audience.
type BorderJWTMintFunc func(ctx context.Context, destination, audience string) (jwt string, expiry time.Time, err error)

type cachedBrokerToken struct {
	token  string
	expiry time.Time
	tags   CallerRevocationTags
}

func purgeMatchingCache(cache *lru.Cache[string, cachedBrokerToken], match func(CallerRevocationTags) bool) int {
	if cache == nil || match == nil {
		return 0
	}
	var toRemove []string
	for _, k := range cache.Keys() {
		if ent, ok := cache.Peek(k); ok && match(ent.tags) {
			toRemove = append(toRemove, k)
		}
	}
	for _, k := range toRemove {
		cache.Remove(k)
	}
	return len(toRemove)
}

// StaticSecretExchanger reads a static secret file from the node's secrets
// directory. A TaskAuthorizationRule cannot alter or replace a static secret.
type StaticSecretExchanger struct {
	secretsDir string
	secretName string
}

// NewStaticSecretExchanger constructs a StaticSecretExchanger for secretName in secretsDir.
func NewStaticSecretExchanger(secretsDir, secretName string) *StaticSecretExchanger {
	return &StaticSecretExchanger{
		secretsDir: secretsDir,
		secretName: secretName,
	}
}

// Exchange reads the secret from disk per request so platform secret rotations apply immediately.
func (e *StaticSecretExchanger) Exchange(_ context.Context, _ string, _ []*api.TaskAuthorizationRule) (string, time.Time, error) {
	if e.secretName == "" {
		return "", time.Time{}, nil
	}
	if filepath.Base(e.secretName) != e.secretName || e.secretName == "." || e.secretName == ".." {
		return "", time.Time{}, fmt.Errorf("credential %q must be a file name", e.secretName)
	}
	data, err := os.ReadFile(filepath.Join(e.secretsDir, e.secretName))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("credential %q: %w (put the file in %s)", e.secretName, errors.Unwrap(err), e.secretsDir)
	}
	cred := strings.TrimSpace(string(data))
	if cred == "" {
		return "", time.Time{}, fmt.Errorf("credential %q is empty", e.secretName)
	}
	return cred, time.Time{}, nil
}

// OIDCFederationExchanger exchanges a Control-Plane-issued ES256 JWT at a cloud
// or third-party RFC 8693 STS endpoint (e.g. Google Workload/Workforce Identity
// Federation or generic OAuth 2.0 token exchange), with optional Google Service
// Account impersonation and scope narrowing from the TAR chain.
type OIDCFederationExchanger struct {
	destName               string
	cfg                    *api.OIDCFederation
	mintJWT                BorderJWTMintFunc
	httpClient             *http.Client
	iamCredentialsEndpoint string

	mu              sync.Mutex
	cache           *lru.Cache[string, cachedBrokerToken]
	revocationCheck func(CallerRevocationTags) bool
}

// SetRevocationCheck installs a synchronous cache-hit revocation predicate.
func (e *OIDCFederationExchanger) SetRevocationCheck(fn func(CallerRevocationTags) bool) {
	e.mu.Lock()
	e.revocationCheck = fn
	e.mu.Unlock()
}

// PurgeMatching synchronously evicts cached cloud tokens whose tags match match.
func (e *OIDCFederationExchanger) PurgeMatching(match func(CallerRevocationTags) bool) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return purgeMatchingCache(e.cache, match)
}

// PurgeAll clears the exchanger's token cache.
func (e *OIDCFederationExchanger) PurgeAll() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cache != nil {
		e.cache.Purge()
	}
}

// CacheLen returns the current number of cached tokens.
func (e *OIDCFederationExchanger) CacheLen() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cache == nil {
		return 0
	}
	return e.cache.Len()
}

// NewOIDCFederationExchanger constructs an OIDCFederationExchanger for destName.
func NewOIDCFederationExchanger(destName string, cfg *api.OIDCFederation, mintJWT BorderJWTMintFunc, httpClient *http.Client) *OIDCFederationExchanger {
	httpClient = hardenBrokerHTTPClient(httpClient, 10*time.Second)
	cache, _ := lru.New[string, cachedBrokerToken](512)
	return &OIDCFederationExchanger{
		destName:               destName,
		cfg:                    cfg,
		mintJWT:                mintJWT,
		httpClient:             httpClient,
		iamCredentialsEndpoint: defaultGoogleIAMCredentialsEndpoint,
		cache:                  cache,
	}
}

// Exchange mints a border JWT and exchanges it at the configured STS endpoint,
// narrowing scopes by the TAR chain while never selecting a broker, audience,
// service account, or scope outside the destination policy.
func (e *OIDCFederationExchanger) Exchange(ctx context.Context, principal string, rules []*api.TaskAuthorizationRule) (string, time.Time, error) {
	if e.cfg == nil {
		return "", time.Time{}, errors.New("oidc_federation config is nil")
	}
	audience := strings.TrimSpace(e.cfg.GetAudience())
	if audience == "" {
		return "", time.Time{}, errors.New("oidc_federation.audience is required")
	}
	tokenEndpoint := strings.TrimSpace(e.cfg.GetTokenEndpoint())
	if tokenEndpoint == "" {
		tokenEndpoint = defaultGoogleSTSEndpoint
	}

	scopes, err := NarrowOIDCScopes(e.cfg.GetScopes(), e.destName, rules)
	if err != nil {
		return "", time.Time{}, err
	}
	_, resources, err := IntersectTaskPermissionsAndResources(e.destName, rules)
	if err != nil {
		return "", time.Time{}, err
	}

	reqStart := time.Now()
	bypassCache := BypassCacheFromContext(ctx)
	cacheKey := brokerCacheKey(ctx, e.destName, principal, audience, e.cfg.GetImpersonate(), scopes, resources, rules)
	if !bypassCache && e.cache != nil {
		e.mu.Lock()
		cached, ok := e.cache.Get(cacheKey)
		revCheck := e.revocationCheck
		if ok && revCheck != nil && revCheck(cached.tags) {
			e.cache.Remove(cacheKey)
			ok = false
		}
		e.mu.Unlock()
		if ok && cached.token != "" && cached.expiry.After(time.Now().Add(10*time.Second)) {
			return cached.token, cached.expiry, nil
		}
	}

	if e.mintJWT == nil {
		return "", time.Time{}, errors.New("border JWT mint function is not configured")
	}
	borderJWT, jwtExpiry, err := e.mintJWT(ctx, e.destName, audience)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("mint border JWT for %s: %w", e.destName, err)
	}

	form := url.Values{}
	form.Set("grant_type", api.GrantTypeTokenExchange)
	form.Set("subject_token", borderJWT)
	form.Set("subject_token_type", api.TokenTypeJWT)
	form.Set("requested_token_type", api.TokenTypeAccessToken)
	form.Set("audience", audience)
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	for _, res := range resources {
		form.Add("resource", res)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("STS exchange at %s failed: %w", tokenEndpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSTSResponseBytes))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("read STS response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("STS %s returned status %d: %s", tokenEndpoint, resp.StatusCode, truncateErrorBody(body))
	}

	var stsResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &stsResp); err != nil || stsResp.AccessToken == "" {
		return "", time.Time{}, fmt.Errorf("invalid STS response from %s", tokenEndpoint)
	}

	expiry := time.Now().Add(5 * time.Minute)
	if stsResp.ExpiresIn > 0 {
		expiry = time.Now().Add(time.Duration(stsResp.ExpiresIn) * time.Second)
	}
	if !jwtExpiry.IsZero() && jwtExpiry.Before(expiry) {
		expiry = jwtExpiry
	}

	finalToken := stsResp.AccessToken
	if sa := strings.TrimSpace(e.cfg.GetImpersonate()); sa != "" {
		impToken, impExpiry, err := e.impersonateServiceAccount(ctx, finalToken, sa, scopes)
		if err != nil {
			return "", time.Time{}, err
		}
		finalToken = impToken
		if !impExpiry.IsZero() && impExpiry.Before(expiry) {
			expiry = impExpiry
		}
	}

	tags := CallerRevocationTagsFromContext(ctx)
	tags.CachedAt = reqStart
	e.mu.Lock()
	if e.revocationCheck != nil && e.revocationCheck(tags) {
		e.mu.Unlock()
		return "", time.Time{}, errors.New("caller credentials revoked during STS exchange")
	}
	if !bypassCache && e.cache != nil {
		e.cache.Add(cacheKey, cachedBrokerToken{token: finalToken, expiry: expiry, tags: tags})
	}
	e.mu.Unlock()
	return finalToken, expiry, nil
}

func (e *OIDCFederationExchanger) impersonateServiceAccount(ctx context.Context, federatedToken, serviceAccount string, scopes []string) (string, time.Time, error) {
	base := strings.TrimRight(e.iamCredentialsEndpoint, "/")
	if base == "" {
		base = defaultGoogleIAMCredentialsEndpoint
	}
	impURL := fmt.Sprintf("%s/v1/projects/-/serviceAccounts/%s:generateAccessToken", base, url.PathEscape(serviceAccount))
	if len(scopes) == 0 {
		scopes = []string{"https://www.googleapis.com/auth/cloud-platform"}
	}
	payload, err := json.Marshal(map[string]any{
		"scope":    scopes,
		"lifetime": "300s",
	})
	if err != nil {
		return "", time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, impURL, bytes.NewReader(payload))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Authorization", "Bearer "+federatedToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("service account impersonation failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSTSResponseBytes))
	if err != nil {
		return "", time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("service account impersonation returned %d: %s", resp.StatusCode, truncateErrorBody(body))
	}
	var impResp struct {
		AccessToken string `json:"accessToken"`
		ExpireTime  string `json:"expireTime"`
	}
	if err := json.Unmarshal(body, &impResp); err != nil || impResp.AccessToken == "" {
		return "", time.Time{}, errors.New("invalid generateAccessToken response")
	}
	var expiry time.Time
	if impResp.ExpireTime != "" {
		expiry, _ = time.Parse(time.RFC3339, impResp.ExpireTime)
	}
	return impResp.AccessToken, expiry, nil
}

// AWSAssumeRoleExchanger exchanges a Control-Plane-issued ES256 JWT at AWS STS
// AssumeRoleWithWebIdentity, compiling the intersected TAR chain into an inline
// IAM session policy intersected with the destination's session_policy template.
type AWSAssumeRoleExchanger struct {
	destName    string
	cfg         *api.AWSAssumeRole
	mintJWT     BorderJWTMintFunc
	httpClient  *http.Client
	stsEndpoint string

	mu              sync.Mutex
	cache           *lru.Cache[string, cachedBrokerToken]
	revocationCheck func(CallerRevocationTags) bool
}

// SetRevocationCheck installs a synchronous cache-hit revocation predicate.
func (e *AWSAssumeRoleExchanger) SetRevocationCheck(fn func(CallerRevocationTags) bool) {
	e.mu.Lock()
	e.revocationCheck = fn
	e.mu.Unlock()
}

// PurgeMatching synchronously evicts cached cloud tokens whose tags match match.
func (e *AWSAssumeRoleExchanger) PurgeMatching(match func(CallerRevocationTags) bool) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return purgeMatchingCache(e.cache, match)
}

// PurgeAll clears the exchanger's token cache.
func (e *AWSAssumeRoleExchanger) PurgeAll() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cache != nil {
		e.cache.Purge()
	}
}

// CacheLen returns the current number of cached tokens.
func (e *AWSAssumeRoleExchanger) CacheLen() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cache == nil {
		return 0
	}
	return e.cache.Len()
}

// NewAWSAssumeRoleExchanger constructs an AWSAssumeRoleExchanger for destName.
func NewAWSAssumeRoleExchanger(destName string, cfg *api.AWSAssumeRole, mintJWT BorderJWTMintFunc, httpClient *http.Client) *AWSAssumeRoleExchanger {
	httpClient = hardenBrokerHTTPClient(httpClient, 10*time.Second)
	cache, _ := lru.New[string, cachedBrokerToken](512)
	return &AWSAssumeRoleExchanger{
		destName:    destName,
		cfg:         cfg,
		mintJWT:     mintJWT,
		httpClient:  httpClient,
		stsEndpoint: defaultAWSSTSEndpoint,
		cache:       cache,
	}
}

// Exchange compiles the intersected session policy and calls AWS STS AssumeRoleWithWebIdentity.
func (e *AWSAssumeRoleExchanger) Exchange(ctx context.Context, principal string, rules []*api.TaskAuthorizationRule) (string, time.Time, error) {
	if e.cfg == nil || strings.TrimSpace(e.cfg.GetRoleArn()) == "" {
		return "", time.Time{}, errors.New("aws_assume_role.role_arn is required")
	}
	roleARN := strings.TrimSpace(e.cfg.GetRoleArn())

	sessionPolicy, err := CompileAWSSessionPolicy(e.cfg.GetSessionPolicy(), e.destName, rules)
	if err != nil {
		return "", time.Time{}, err
	}

	reqStart := time.Now()
	bypassCache := BypassCacheFromContext(ctx)
	cacheKey := brokerCacheKey(ctx, e.destName, principal, roleARN, sessionPolicy, nil, nil, rules)
	if !bypassCache && e.cache != nil {
		e.mu.Lock()
		cached, ok := e.cache.Get(cacheKey)
		revCheck := e.revocationCheck
		if ok && revCheck != nil && revCheck(cached.tags) {
			e.cache.Remove(cacheKey)
			ok = false
		}
		e.mu.Unlock()
		if ok && cached.token != "" && cached.expiry.After(time.Now().Add(10*time.Second)) {
			return cached.token, cached.expiry, nil
		}
	}

	if e.mintJWT == nil {
		return "", time.Time{}, errors.New("border JWT mint function is not configured")
	}
	borderJWT, jwtExpiry, err := e.mintJWT(ctx, e.destName, "sts.amazonaws.com")
	if err != nil {
		return "", time.Time{}, fmt.Errorf("mint border JWT for AWS %s: %w", e.destName, err)
	}

	endpoint := strings.TrimSpace(e.stsEndpoint)
	if endpoint == "" {
		endpoint = defaultAWSSTSEndpoint
	}
	bc := &boundedHTTPClient{client: e.httpClient, limit: maxSTSResponseBytes}
	stsClient := awssts.New(awssts.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(endpoint),
		HTTPClient:   bc,
		Credentials:  aws.AnonymousCredentials{},
		Retryer:      aws.NopRetryer{},
	})
	input := &awssts.AssumeRoleWithWebIdentityInput{
		RoleArn:          aws.String(roleARN),
		RoleSessionName:  aws.String(sanitizeAWSSessionName(principal)),
		WebIdentityToken: aws.String(borderJWT),
	}
	if sessionPolicy != "" {
		input.Policy = aws.String(sessionPolicy)
	}
	out, err := stsClient.AssumeRoleWithWebIdentity(ctx, input)
	if err != nil {
		return "", time.Time{}, formatAWSSTSError(err, bc.lastStatus, bc.errSnippet.Bytes())
	}
	if out == nil || out.Credentials == nil {
		return "", time.Time{}, errors.New("AWS STS AssumeRoleWithWebIdentity response missing session token")
	}
	token := strings.TrimSpace(aws.ToString(out.Credentials.SessionToken))
	if token == "" {
		return "", time.Time{}, errors.New("AWS STS AssumeRoleWithWebIdentity response missing session token")
	}
	var expiry time.Time
	if out.Credentials.Expiration != nil {
		expiry = *out.Credentials.Expiration
	}
	if expiry.IsZero() {
		expiry = time.Now().Add(15 * time.Minute)
	}
	if !jwtExpiry.IsZero() && jwtExpiry.Before(expiry) {
		expiry = jwtExpiry
	}

	tags := CallerRevocationTagsFromContext(ctx)
	tags.CachedAt = reqStart
	e.mu.Lock()
	if e.revocationCheck != nil && e.revocationCheck(tags) {
		e.mu.Unlock()
		return "", time.Time{}, errors.New("caller credentials revoked during AWS STS exchange")
	}
	if !bypassCache && e.cache != nil {
		e.cache.Add(cacheKey, cachedBrokerToken{token: token, expiry: expiry, tags: tags})
	}
	e.mu.Unlock()
	return token, expiry, nil
}

type boundedReadCloser struct {
	io.Reader
	closer io.Closer
}

func (b boundedReadCloser) Close() error {
	return b.closer.Close()
}

// limitedSnippetBuffer captures at most max bytes written to it so error
// reporting can include a bounded snippet without buffering large responses.
type limitedSnippetBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedSnippetBuffer) Write(p []byte) (int, error) {
	if rem := b.max - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedSnippetBuffer) Bytes() []byte {
	return b.buf.Bytes()
}

type boundedHTTPClient struct {
	client     *http.Client
	limit      int64
	lastStatus int
	errSnippet limitedSnippetBuffer
}

// Do honors the standard http.Client.Do / aws.HTTPClient contract by returning
// (resp, nil) on non-200 HTTP responses with resp.Body capped at c.limit so
// the AWS SDK can deserialize structured STS XML error types.
func (c *boundedHTTPClient) Do(req *http.Request) (*http.Response, error) {
	resp, err := c.client.Do(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}
	c.lastStatus = resp.StatusCode
	limited := io.LimitReader(resp.Body, c.limit)
	if resp.StatusCode != http.StatusOK {
		c.errSnippet = limitedSnippetBuffer{max: maxSTSErrorSnippetBytes + 1}
		limited = io.TeeReader(limited, &c.errSnippet)
	}
	resp.Body = boundedReadCloser{
		Reader: limited,
		closer: resp.Body,
	}
	return resp, nil
}

func formatAWSSTSError(err error, statusCode int, snippet []byte) error {
	if len(err.Error()) > maxSTSErrorSnippetBytes+128 {
		return fmt.Errorf("AWS STS AssumeRoleWithWebIdentity failed (status %d): %s", statusCode, truncateErrorBody([]byte(err.Error())))
	}
	if statusCode != 0 && statusCode != http.StatusOK && len(snippet) > maxSTSErrorSnippetBytes {
		return fmt.Errorf("AWS STS AssumeRoleWithWebIdentity failed (%s): %w", truncateErrorBody(snippet), err)
	}
	return fmt.Errorf("AWS STS AssumeRoleWithWebIdentity failed: %w", err)
}

func sanitizeAWSSessionName(principal string) string {
	if principal == "" {
		return "mesh-session"
	}
	var b strings.Builder
	for _, r := range principal {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '=' || r == ',' || r == '.' || r == '@' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() < 2 {
		return "mesh-session"
	}
	return b.String()
}

// PlatformIdentityExchanger fetches an access token from the node's own cloud
// metadata server (e.g. GKE Workload Identity / GCE instance metadata).
type PlatformIdentityExchanger struct {
	destName         string
	cfg              *api.PlatformIdentity
	httpClient       *http.Client
	metadataEndpoint string
}

// NewPlatformIdentityExchanger constructs a PlatformIdentityExchanger.
func NewPlatformIdentityExchanger(destName string, cfg *api.PlatformIdentity, httpClient *http.Client) *PlatformIdentityExchanger {
	httpClient = hardenBrokerHTTPClient(httpClient, 5*time.Second)
	return &PlatformIdentityExchanger{
		destName:         destName,
		cfg:              cfg,
		httpClient:       httpClient,
		metadataEndpoint: defaultGCEMetadataTokenEndpoint,
	}
}

// Exchange queries the platform metadata server with scopes narrowed by the TAR chain.
func (e *PlatformIdentityExchanger) Exchange(ctx context.Context, _ string, rules []*api.TaskAuthorizationRule) (string, time.Time, error) {
	var policyScopes []string
	if e.cfg != nil {
		policyScopes = e.cfg.GetScopes()
	}
	scopes, err := NarrowOIDCScopes(policyScopes, e.destName, rules)
	if err != nil {
		return "", time.Time{}, err
	}
	endpoint := strings.TrimSpace(e.metadataEndpoint)
	if endpoint == "" {
		endpoint = defaultGCEMetadataTokenEndpoint
	}
	if len(scopes) > 0 {
		u, err := url.Parse(endpoint)
		if err == nil {
			q := u.Query()
			q.Set("scopes", strings.Join(scopes, ","))
			u.RawQuery = q.Encode()
			endpoint = u.String()
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("platform metadata request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSTSResponseBytes))
	if err != nil {
		return "", time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("platform metadata returned %d: %s", resp.StatusCode, truncateErrorBody(body))
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokResp); err != nil || tokResp.AccessToken == "" {
		return "", time.Time{}, errors.New("invalid platform metadata token response")
	}
	expiry := time.Now().Add(5 * time.Minute)
	if tokResp.ExpiresIn > 0 {
		expiry = time.Now().Add(time.Duration(tokResp.ExpiresIn) * time.Second)
	}
	return tokResp.AccessToken, expiry, nil
}

// NarrowOIDCScopes computes the intersection of policyScopes with any OAuth
// scope constraints carried in the TaskAuthorizationRule chain for destName.
// It enforces the "TAR narrows, never selects" invariant:
//   - A TAR can shrink policyScopes to a subset.
//   - A TAR can never add a scope that is not in policyScopes.
//   - If a TAR specifies scope constraints that have an empty intersection with
//     policyScopes, NarrowOIDCScopes returns an error so the exchange fails closed.
func NarrowOIDCScopes(policyScopes []string, destName string, rules []*api.TaskAuthorizationRule) ([]string, error) {
	current := slices.Clone(policyScopes)
	targetSvc := api.EgressServicePrefix + api.NormalizeMeshHost(strings.TrimPrefix(destName, api.EgressServicePrefix))

	for _, tar := range rules {
		if tar == nil {
			continue
		}
		var tarPerms []string
		matchedRule := false
		for _, r := range tar.GetRules() {
			if !taskRuleMatchesService(r, targetSvc) {
				continue
			}
			matchedRule = true
			for _, p := range r.GetOperation().GetAllowedPermissions() {
				p = strings.TrimSpace(p)
				if p != "" {
					tarPerms = append(tarPerms, p)
				}
			}
		}
		if !matchedRule {
			return nil, fmt.Errorf("task authorization rule %q does not allow service %s", tar.GetName(), targetSvc)
		}
		if len(policyScopes) == 0 || len(tarPerms) == 0 {
			continue
		}
		hasScopeCandidate := false
		for _, p := range tarPerms {
			if isOAuthScopeCandidate(p, policyScopes) {
				hasScopeCandidate = true
				break
			}
		}
		if !hasScopeCandidate {
			continue
		}
		var next []string
		for _, s := range current {
			if matchesAnyWildcard(s, tarPerms) {
				next = append(next, s)
			}
		}
		if len(next) == 0 {
			return nil, fmt.Errorf("task authorization rule %q narrows OAuth scopes to an empty intersection with policy scopes", tar.GetName())
		}
		current = next
	}
	if len(policyScopes) == 0 {
		return nil, nil
	}
	return current, nil
}

func isOAuthScopeCandidate(perm string, policyScopes []string) bool {
	if matchesAnyWildcard(perm, policyScopes) {
		return true
	}
	for _, s := range policyScopes {
		if matchesWildcardPattern(perm, s) {
			return true
		}
	}
	if strings.HasPrefix(perm, "https://") || strings.HasPrefix(perm, "http://") {
		return true
	}
	if strings.Contains(perm, "/") && strings.Contains(perm, ".") {
		return false
	}
	return true
}

// IntersectTaskPermissionsAndResources computes the intersection of
// allowed_permissions and allowed_resources across all TaskAuthorizationRules
// in rules that match egress://<destName>. If two TARs in the chain specify
// disjoint permissions or disjoint resources, an error is returned.
func IntersectTaskPermissionsAndResources(destName string, rules []*api.TaskAuthorizationRule) (perms []string, resources []string, err error) {
	targetSvc := api.EgressServicePrefix + api.NormalizeMeshHost(strings.TrimPrefix(destName, api.EgressServicePrefix))
	hasPerms := false
	hasResources := false

	for _, tar := range rules {
		if tar == nil {
			continue
		}
		var rulePerms []string
		var ruleResources []string
		matchedRule := false
		for _, r := range tar.GetRules() {
			if !taskRuleMatchesService(r, targetSvc) {
				continue
			}
			matchedRule = true
			for _, p := range r.GetOperation().GetAllowedPermissions() {
				if p = strings.TrimSpace(p); p != "" && !slices.Contains(rulePerms, p) {
					rulePerms = append(rulePerms, p)
				}
			}
			for _, res := range r.GetAllowedResources() {
				if res = strings.TrimSpace(res); res != "" && !slices.Contains(ruleResources, res) {
					ruleResources = append(ruleResources, res)
				}
			}
		}
		if !matchedRule {
			return nil, nil, fmt.Errorf("task authorization rule %q does not allow service %s", tar.GetName(), targetSvc)
		}
		if len(rulePerms) > 0 {
			if !hasPerms {
				perms = rulePerms
				hasPerms = true
			} else {
				perms = intersectWildcardSets(perms, rulePerms)
				if len(perms) == 0 {
					return nil, nil, fmt.Errorf("task authorization rule %q has empty allowed_permissions intersection", tar.GetName())
				}
			}
		}
		if len(ruleResources) > 0 {
			if !hasResources {
				resources = ruleResources
				hasResources = true
			} else {
				resources = intersectWildcardSets(resources, ruleResources)
				if len(resources) == 0 {
					return nil, nil, fmt.Errorf("task authorization rule %q has empty allowed_resources intersection", tar.GetName())
				}
			}
		}
	}
	return perms, resources, nil
}

// awsPolicyClause represents one TAR-permitted (actions, resources) pair.
// An empty slice on either axis means that axis is unconstrained by the TAR.
type awsPolicyClause struct {
	actions   []string
	resources []string
}

type parsedAWSStatement struct {
	raw       map[string]any
	effect    string // "Allow" or "Deny"
	actions   []string
	resources []string
	actionKey string
	resKey    string
	sidKey    string
}

func intersectAWSClauses(a, b awsPolicyClause) (awsPolicyClause, bool) {
	var actions []string
	switch {
	case len(a.actions) == 0:
		actions = b.actions
	case len(b.actions) == 0:
		actions = a.actions
	default:
		actions = intersectWildcardSets(a.actions, b.actions)
		if len(actions) == 0 {
			return awsPolicyClause{}, false
		}
	}

	var resources []string
	switch {
	case len(a.resources) == 0:
		resources = b.resources
	case len(b.resources) == 0:
		resources = a.resources
	default:
		resources = intersectWildcardSets(a.resources, b.resources)
		if len(resources) == 0 {
			return awsPolicyClause{}, false
		}
	}

	return awsPolicyClause{actions: actions, resources: resources}, true
}

const maxAWSPolicyClauses = 128

func deduplicateAWSClauses(clauses []awsPolicyClause) []awsPolicyClause {
	if len(clauses) == 0 {
		return clauses
	}
	seen := make(map[string]struct{}, len(clauses))
	out := make([]awsPolicyClause, 0, len(clauses))
	for _, c := range clauses {
		actions := slices.Clone(c.actions)
		resources := slices.Clone(c.resources)
		slices.Sort(actions)
		slices.Sort(resources)
		key := strings.Join(actions, "\x00") + "\x01" + strings.Join(resources, "\x00")
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, awsPolicyClause{actions: actions, resources: resources})
	}
	return out
}

func intersectTaskClauses(destName string, rules []*api.TaskAuthorizationRule) (clauses []awsPolicyClause, constrained bool, err error) {
	targetSvc := api.EgressServicePrefix + api.NormalizeMeshHost(strings.TrimPrefix(destName, api.EgressServicePrefix))
	var current []awsPolicyClause
	initialized := false

	for _, tar := range rules {
		if tar == nil {
			continue
		}
		matchedService := false
		var tarClauses []awsPolicyClause
		for _, r := range tar.GetRules() {
			if !taskRuleMatchesService(r, targetSvc) {
				continue
			}
			matchedService = true
			var rPerms []string
			for _, p := range r.GetOperation().GetAllowedPermissions() {
				if p = strings.TrimSpace(p); p != "" && !slices.Contains(rPerms, p) {
					rPerms = append(rPerms, p)
				}
			}
			var rRes []string
			for _, res := range r.GetAllowedResources() {
				if res = strings.TrimSpace(res); res != "" && !slices.Contains(rRes, res) {
					rRes = append(rRes, res)
				}
			}
			if len(rPerms) == 0 && len(rRes) == 0 {
				continue
			}
			tarClauses = append(tarClauses, awsPolicyClause{actions: rPerms, resources: rRes})
		}
		if !matchedService {
			return nil, false, fmt.Errorf("task authorization rule %q does not allow service %s", tar.GetName(), targetSvc)
		}
		tarClauses = deduplicateAWSClauses(tarClauses)
		if len(tarClauses) == 0 {
			continue
		}
		if !initialized {
			if len(tarClauses) > maxAWSPolicyClauses {
				return nil, false, fmt.Errorf("task authorization rule %q exceeds maximum AWS policy clauses (%d)", tar.GetName(), maxAWSPolicyClauses)
			}
			current = tarClauses
			initialized = true
			continue
		}
		var next []awsPolicyClause
		for _, a := range current {
			for _, b := range tarClauses {
				if merged, ok := intersectAWSClauses(a, b); ok {
					next = append(next, merged)
					if len(next) > maxAWSPolicyClauses*4 {
						next = deduplicateAWSClauses(next)
						if len(next) > maxAWSPolicyClauses {
							return nil, false, fmt.Errorf("task authorization rule %q exceeds maximum AWS policy clauses (%d)", tar.GetName(), maxAWSPolicyClauses)
						}
					}
				}
			}
		}
		next = deduplicateAWSClauses(next)
		if len(next) == 0 {
			return nil, false, fmt.Errorf("task authorization rule %q has empty allowed_permissions/allowed_resources intersection", tar.GetName())
		}
		if len(next) > maxAWSPolicyClauses {
			return nil, false, fmt.Errorf("task authorization rule %q exceeds maximum AWS policy clauses (%d)", tar.GetName(), maxAWSPolicyClauses)
		}
		current = next
	}
	if !initialized {
		return nil, false, nil
	}
	return current, true, nil
}

func parseAWSSessionPolicyTemplate(templateJSON string) (string, []parsedAWSStatement, error) {
	var doc struct {
		Version   string          `json:"Version"`
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(templateJSON), &doc); err != nil {
		return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy JSON: %w", err)
	}
	trimmedStmt := bytes.TrimSpace(doc.Statement)
	if len(trimmedStmt) == 0 || string(trimmedStmt) == "null" {
		return "", nil, errors.New("invalid aws_assume_role.session_policy: missing Statement")
	}

	var rawStmts []map[string]any
	switch trimmedStmt[0] {
	case '[':
		if err := json.Unmarshal(trimmedStmt, &rawStmts); err != nil {
			return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy Statement array: %w", err)
		}
	case '{':
		var st map[string]any
		if err := json.Unmarshal(trimmedStmt, &st); err != nil {
			return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy Statement object: %w", err)
		}
		rawStmts = []map[string]any{st}
	default:
		return "", nil, errors.New("invalid aws_assume_role.session_policy: Statement must be an object or array")
	}
	if len(rawStmts) == 0 {
		return "", nil, errors.New("invalid aws_assume_role.session_policy: Statement list is empty")
	}

	parsed := make([]parsedAWSStatement, 0, len(rawStmts))
	allowCount := 0
	for i, m := range rawStmts {
		if m == nil {
			return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy: statement[%d] is null", i)
		}
		seenLower := make(map[string]bool, len(m))
		var effectKey, actionKey, resKey, sidKey string
		for k := range m {
			lk := strings.ToLower(k)
			if seenLower[lk] {
				return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy: statement[%d] has duplicate key %q", i, k)
			}
			seenLower[lk] = true
			switch lk {
			case "notaction", "notresource", "principal", "notprincipal":
				return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy: statement[%d] uses unsupported field %q", i, k)
			case "effect":
				effectKey = k
			case "action":
				actionKey = k
			case "resource":
				resKey = k
			case "sid":
				sidKey = k
			}
		}
		effectRaw, ok := m[effectKey].(string)
		if !ok {
			return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy: statement[%d] missing string Effect", i)
		}
		var effect string
		switch {
		case strings.EqualFold(effectRaw, "Allow"):
			effect = "Allow"
			allowCount++
		case strings.EqualFold(effectRaw, "Deny"):
			effect = "Deny"
		default:
			return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy: statement[%d] has unsupported Effect %q", i, effectRaw)
		}
		actions, ok := parseAWSStringOrSlice(m[actionKey])
		if !ok || len(actions) == 0 {
			return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy: statement[%d] must specify non-empty Action", i)
		}
		for _, a := range actions {
			if err := validateAWSAction(a); err != nil {
				return "", nil, err
			}
		}
		resources, ok := parseAWSStringOrSlice(m[resKey])
		if !ok || len(resources) == 0 {
			return "", nil, fmt.Errorf("invalid aws_assume_role.session_policy: statement[%d] must specify non-empty Resource", i)
		}
		for _, res := range resources {
			if err := validateAWSResource(res); err != nil {
				return "", nil, err
			}
		}
		parsed = append(parsed, parsedAWSStatement{
			raw:       m,
			effect:    effect,
			actions:   actions,
			resources: resources,
			actionKey: actionKey,
			resKey:    resKey,
			sidKey:    sidKey,
		})
	}
	if allowCount == 0 {
		return "", nil, errors.New("invalid aws_assume_role.session_policy: must contain at least one Allow statement")
	}
	version := doc.Version
	if version == "" {
		version = "2012-10-17"
	}
	return version, parsed, nil
}

// CompileAWSSessionPolicy compiles an inline AWS IAM session policy JSON from
// the destination's session_policy template intersected with the TAR chain.
// It enforces the "TAR narrows, never selects" invariant while preserving per-
// statement Action/Resource boundaries, Deny statements, and Condition blocks
// (never flattening statements or cross-multiplying Action x Resource).
func CompileAWSSessionPolicy(templateJSON, destName string, rules []*api.TaskAuthorizationRule) (string, error) {
	tarClauses, hasTARConstraint, err := intersectTaskClauses(destName, rules)
	if err != nil {
		return "", err
	}

	hasTemplate := strings.TrimSpace(templateJSON) != ""
	var version string
	var tmplStmts []parsedAWSStatement
	if hasTemplate {
		version, tmplStmts, err = parseAWSSessionPolicyTemplate(templateJSON)
		if err != nil {
			return "", err
		}
	} else {
		version = "2012-10-17"
	}

	if !hasTemplate && !hasTARConstraint {
		return "", nil
	}

	var outStmts []map[string]any
	switch {
	case hasTemplate && !hasTARConstraint:
		// Preserve every template statement verbatim (including Deny and Condition).
		outStmts = make([]map[string]any, 0, len(tmplStmts))
		for _, st := range tmplStmts {
			outStmts = append(outStmts, maps.Clone(st.raw))
		}
	case !hasTemplate && hasTARConstraint:
		// Emit one Allow statement per TAR clause so distinct TaskRules never
		// cross-multiply their Actions and Resources.
		outStmts = make([]map[string]any, 0, len(tarClauses))
		for _, c := range tarClauses {
			actions := c.actions
			if len(actions) == 0 {
				actions = []string{"*"}
			}
			resources := c.resources
			if len(resources) == 0 {
				resources = []string{"*"}
			}
			for _, a := range actions {
				if err := validateAWSAction(a); err != nil {
					return "", err
				}
			}
			for _, res := range resources {
				if err := validateAWSResource(res); err != nil {
					return "", err
				}
			}
			outStmts = append(outStmts, map[string]any{
				"Effect":   "Allow",
				"Action":   actions,
				"Resource": resources,
			})
		}
	default:
		// Both template and TAR constraints present: narrow each Allow statement
		// independently against each TAR clause (keeping its Condition intact),
		// and preserve every Deny statement verbatim.
		allowCount := 0
		for _, st := range tmplStmts {
			if st.effect == "Deny" {
				outStmts = append(outStmts, maps.Clone(st.raw))
				continue
			}
			var matched []map[string]any
			for _, c := range tarClauses {
				actions := st.actions
				if len(c.actions) > 0 {
					actions = intersectWildcardSets(st.actions, c.actions)
					if len(actions) == 0 {
						continue
					}
				}
				resources := st.resources
				if len(c.resources) > 0 {
					resources = intersectWildcardSets(st.resources, c.resources)
					if len(resources) == 0 {
						continue
					}
				}
				for _, a := range actions {
					if err := validateAWSAction(a); err != nil {
						return "", err
					}
				}
				for _, res := range resources {
					if err := validateAWSResource(res); err != nil {
						return "", err
					}
				}
				cp := maps.Clone(st.raw)
				cp[st.actionKey] = actions
				cp[st.resKey] = resources
				matched = append(matched, cp)
			}
			if len(matched) > 1 && st.sidKey != "" {
				// Avoid duplicate Sid values if one Allow statement splits across multiple TAR clauses.
				for _, m := range matched {
					delete(m, st.sidKey)
				}
			}
			allowCount += len(matched)
			outStmts = append(outStmts, matched...)
		}
		if allowCount == 0 {
			return "", errors.New("task allowed_permissions/allowed_resources have empty intersection with AWS session_policy template")
		}
	}

	policyDoc := map[string]any{
		"Version":   version,
		"Statement": outStmts,
	}
	encoded, err := json.Marshal(policyDoc)
	if err != nil {
		return "", err
	}
	if len(encoded) > maxAWSSessionPolicyBytes {
		return "", fmt.Errorf("compiled AWS session policy (%d bytes) exceeds %d byte limit", len(encoded), maxAWSSessionPolicyBytes)
	}
	return string(encoded), nil
}

func isASCIIAlphaNum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func validateAWSAction(a string) error {
	if a == "*" {
		return nil
	}
	svc, act, ok := strings.Cut(a, ":")
	if !ok || svc == "" || act == "" {
		return fmt.Errorf("invalid AWS IAM action %q: expected <service>:<action>", a)
	}
	for _, r := range svc {
		if !isASCIIAlphaNum(r) && r != '-' {
			return fmt.Errorf("invalid character in AWS IAM service prefix %q", a)
		}
	}
	for _, r := range act {
		if !isASCIIAlphaNum(r) && r != '*' && r != '?' && r != '-' && r != '_' {
			return fmt.Errorf("invalid character in AWS IAM action %q", a)
		}
	}
	return nil
}

func validateAWSResource(res string) error {
	if res == "*" {
		return nil
	}
	if !strings.HasPrefix(res, "arn:") {
		return fmt.Errorf("invalid AWS IAM resource %q: must be \"*\" or an ARN", res)
	}
	for _, r := range res {
		if r <= 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return fmt.Errorf("invalid character in AWS IAM resource %q", res)
		}
	}
	return nil
}

func parseAWSStringOrSlice(v any) ([]string, bool) {
	switch val := v.(type) {
	case string:
		if s := strings.TrimSpace(val); s != "" {
			return []string{s}, true
		}
		return nil, false
	case []any:
		if len(val) == 0 {
			return nil, false
		}
		out := make([]string, 0, len(val))
		for _, item := range val {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			s = strings.TrimSpace(s)
			if s == "" {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case []string:
		if len(val) == 0 {
			return nil, false
		}
		out := make([]string, 0, len(val))
		for _, s := range val {
			s = strings.TrimSpace(s)
			if s == "" {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func taskRuleMatchesService(r *api.TaskRule, targetSvc string) bool {
	if r == nil || len(r.GetAllowedServices()) == 0 {
		return false
	}
	svcType, svcName := api.ParseServiceTarget(targetSvc)
	if svcType == api.ServiceTypeStringEgress && len(r.GetOperation().GetAllowedTools()) > 0 {
		return false
	}
	for _, pat := range r.GetAllowedServices() {
		if api.MatchServicePattern(pat, svcType, svcName) {
			return true
		}
	}
	return false
}

func matchesAnyWildcard(val string, patterns []string) bool {
	for _, pat := range patterns {
		if matchesWildcardPattern(pat, val) {
			return true
		}
	}
	return false
}

func matchesWildcardPattern(pattern, value string) bool {
	pattern = strings.TrimSpace(pattern)
	value = strings.TrimSpace(value)
	if pattern == "*" || pattern == value {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(value, prefix)
	}
	return false
}

func intersectWildcardSets(a, b []string) []string {
	var out []string
	addUnique := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, x := range a {
		for _, y := range b {
			switch {
			case matchesWildcardPattern(x, y):
				addUnique(y)
			case matchesWildcardPattern(y, x):
				addUnique(x)
			}
		}
	}
	return out
}

func brokerCacheKey(ctx context.Context, destName, principal, targetID, extra string, scopes, resources []string, rules []*api.TaskAuthorizationRule) string {
	h := sha256.New()
	if b := CallerBiscuitFromContext(ctx); len(b) > 0 {
		_, _ = h.Write(b)
	}
	_, _ = h.Write([]byte("|" + principal + "|"))
	for _, r := range rules {
		if r != nil {
			if raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(r); err == nil {
				_, _ = h.Write(raw)
			} else {
				_, _ = h.Write([]byte(r.GetName()))
			}
			_, _ = h.Write([]byte(";"))
		}
	}
	_, _ = h.Write([]byte("|" + destName + "|" + targetID + "|" + extra + "|" + strings.Join(scopes, ",") + "|" + strings.Join(resources, ",")))
	return hex.EncodeToString(h.Sum(nil))
}
