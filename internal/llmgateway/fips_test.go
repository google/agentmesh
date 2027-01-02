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

package llmgateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
)

func TestCloudCredentialHTTPClient(t *testing.T) {
	tests := []struct {
		name              string
		wantTimeout       time.Duration
		wantTLS13WhenFIPS bool
	}{
		{
			name:              "default cloud credential client",
			wantTimeout:       30 * time.Second,
			wantTLS13WhenFIPS: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := cloudCredentialHTTPClient()
			if client == nil {
				t.Fatal("cloudCredentialHTTPClient() returned nil")
			}
			if client.Timeout != tc.wantTimeout {
				t.Fatalf("Timeout = %v, want %v", client.Timeout, tc.wantTimeout)
			}
			tr, ok := client.Transport.(*http.Transport)
			if !ok || tr == nil {
				t.Fatalf("Transport = %T, want non-nil *http.Transport", client.Transport)
			}
			if fipsmode.Active() && tc.wantTLS13WhenFIPS {
				if tr.TLSClientConfig == nil {
					t.Fatal("Transport.TLSClientConfig is nil in FIPS mode, want TLS 1.3 config")
				}
				if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
					t.Fatalf("TLSClientConfig.MinVersion = %#x, want TLS 1.3 (%#x)", tr.TLSClientConfig.MinVersion, tls.VersionTLS13)
				}
				if tr.TLSClientConfig.InsecureSkipVerify {
					t.Fatal("TLSClientConfig.InsecureSkipVerify = true in FIPS mode, want false")
				}
			}
		})
	}
}

func TestHasAWSCustomCABundle(t *testing.T) {
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caPath, []byte("placeholder"), 0o600); err != nil {
		t.Fatalf("WriteFile(ca.pem): %v", err)
	}
	cfgDefaultCA := filepath.Join(tmpDir, "config-default-ca")
	if err := os.WriteFile(cfgDefaultCA, []byte("[default]\nca_bundle = "+caPath+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(config-default-ca): %v", err)
	}
	cfgNamedCA := filepath.Join(tmpDir, "config-named-ca")
	if err := os.WriteFile(cfgNamedCA, []byte("[default]\nregion = us-east-1\n[profile custom]\nca_bundle = "+caPath+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(config-named-ca): %v", err)
	}
	cfgNoCA := filepath.Join(tmpDir, "config-no-ca")
	if err := os.WriteFile(cfgNoCA, []byte("[default]\nregion = us-east-1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(config-no-ca): %v", err)
	}
	emptyCreds := filepath.Join(tmpDir, "credentials-empty")
	if err := os.WriteFile(emptyCreds, []byte(""), 0o600); err != nil {
		t.Fatalf("WriteFile(credentials-empty): %v", err)
	}

	tests := []struct {
		name       string
		envCABund  string
		envCfgFile string
		envProfile string
		profile    string
		want       bool
	}{
		{
			name:       "no custom CA bundle",
			envCfgFile: cfgNoCA,
			want:       false,
		},
		{
			name:       "AWS_CA_BUNDLE env var set",
			envCABund:  caPath,
			envCfgFile: cfgNoCA,
			want:       true,
		},
		{
			name:       "default profile ca_bundle in AWS_CONFIG_FILE",
			envCfgFile: cfgDefaultCA,
			want:       true,
		},
		{
			name:       "named profile ca_bundle via arg",
			envCfgFile: cfgNamedCA,
			profile:    "custom",
			want:       true,
		},
		{
			name:       "named profile ca_bundle via AWS_PROFILE",
			envCfgFile: cfgNamedCA,
			envProfile: "custom",
			want:       true,
		},
		{
			name:       "default profile without ca_bundle when named profile has one",
			envCfgFile: cfgNamedCA,
			want:       false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AWS_CA_BUNDLE", tc.envCABund)
			t.Setenv("AWS_CONFIG_FILE", tc.envCfgFile)
			t.Setenv("AWS_SHARED_CREDENTIALS_FILE", emptyCreds)
			t.Setenv("AWS_PROFILE", tc.envProfile)

			got := hasAWSCustomCABundle(context.Background(), tc.profile)
			if got != tc.want {
				t.Fatalf("hasAWSCustomCABundle(%q) = %v, want %v", tc.profile, got, tc.want)
			}
		})
	}
}

func TestBuildAnthropicClientBedrockWithCustomCABundle(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-aws-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	caPath := filepath.Join(t.TempDir(), "aws-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile(aws-ca.pem): %v", err)
	}

	t.Setenv("AWS_CA_BUNDLE", caPath)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	t.Setenv("AWS_REGION", "us-east-1")

	_, err = buildAnthropicClient(context.Background(), api.GatewayProviderConfig{
		Name:      "bedrock-ca-test",
		Backend:   api.GatewayBackendBedrock,
		AWSRegion: "us-east-1",
	}, "", HardenedHTTPClient(false, false), nil)
	if err != nil {
		t.Fatalf("buildAnthropicClient(bedrock with AWS_CA_BUNDLE) failed: %v", err)
	}
}
