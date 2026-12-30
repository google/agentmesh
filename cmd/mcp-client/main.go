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

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/fipsmode"
	"github.com/google/agentmesh/internal/version"
)

func main() {
	serverURL := flag.String("url", "", "MCP server URL or Sidecar API base URL (e.g. http://localhost:8080/)")
	toolName := flag.String("tool", "", "Tool to call")
	toolArgs := flag.String("args", "{}", "JSON arguments for the tool or discovery parameters")
	timeoutArgs := flag.Int("timeout", 10, "Timeout in seconds")
	listTools := flag.Bool("list", false, "List available tools and exit")
	prettyOpt := flag.Bool("pretty", stdoutIsTerminal(), "Pretty-print JSON output (default: when stdout is a terminal)")
	streamOpt := flag.Bool("stream", false, "Enable streaming mode for service discovery HTTP API")
	tokenOpt := flag.String("token", "", "Authorization Bearer token for protected sidecar endpoints (deprecated: prefer -token-path or AGENTMESH_API_TOKEN)")
	tokenPathOpt := flag.String("token-path", "", "Path to file containing the Authorization Bearer token (or env AGENTMESH_API_TOKEN)")
	showVersion := flag.Bool("version", false, "Print the version and exit")
	fipsFlag := flag.Bool("fips", fipsmode.BuildStrict(), "Require strict FIPS 140-3 runtime enforcement (or env AGENTMESH_FIPS=true); requires a validated Go cryptographic module (GOFIPS140=v1.26.0) and GODEBUG=fips140=only")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.FullString())
		return
	}

	fipsRequired, fipsErr := fipsmode.ResolveFlag(*fipsFlag)
	if fipsErr != nil {
		log.Fatalf("Invalid FIPS configuration: %v", fipsErr)
	}
	if fipsErr := fipsmode.Validate(fipsRequired); fipsErr != nil {
		log.Fatalf("FIPS 140-3 startup check failed: %v", fipsErr)
	}
	if fipsRequired || fipsmode.Enabled() {
		log.Printf("mcp-client FIPS 140-3 mode: %s", fipsmode.Summary())
	}

	resolvedToken := strings.TrimSpace(*tokenOpt)
	if *tokenPathOpt != "" {
		data, err := os.ReadFile(*tokenPathOpt)
		if err != nil {
			log.Fatalf("Failed to read -token-path %s: %v", *tokenPathOpt, err)
		}
		resolvedToken = strings.TrimSpace(string(data))
	} else if resolvedToken == "" {
		resolvedToken = strings.TrimSpace(os.Getenv("AGENTMESH_API_TOKEN"))
	}

	if *serverURL == "" {
		log.Fatal("Must specify -url")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutArgs)*time.Second)
	defer cancel()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigs
		fmt.Println("Received signal, shutting down...")
		cancel()
	}()

	baseTransport := http.DefaultTransport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := dt.Clone()
		tlsCfg, err := fipsmode.TLSConfig(tr.TLSClientConfig)
		if err != nil {
			log.Fatalf("Failed to configure TLS: %v", err)
		}
		tr.TLSClientConfig = tlsCfg
		baseTransport = tr
	}
	httpClient := &http.Client{Transport: baseTransport}

	if *streamOpt {
		var args map[string]string
		if *toolArgs != "" {
			if err := json.Unmarshal([]byte(*toolArgs), &args); err != nil {
				log.Fatalf("Failed to parse args: %v", err)
			}
		}
		serviceType := args["type"]
		serviceName := args["name"]

		if serviceType == "" {
			log.Fatal("Must specify 'type' in -args (e.g. -args '{\"type\":\"mcp\"}')")
		}

		// Construct URL
		baseURL := strings.TrimSuffix(*serverURL, "/mcp")
		baseURL = strings.TrimSuffix(baseURL, "/")
		if !strings.Contains(baseURL, "/mesh/service/discover") {
			baseURL = baseURL + "/mesh/service/discover"
		}

		u, err := url.Parse(baseURL)
		if err != nil {
			log.Fatalf("Invalid discovery URL: %v", err)
		}
		q := u.Query()
		q.Set("type", serviceType)
		q.Set("stream", "true")
		if serviceName != "" {
			q.Set("name", serviceName)
		}
		if *timeoutArgs > 0 {
			q.Set("timeout", fmt.Sprintf("%ds", *timeoutArgs))
		}
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
		if err != nil {
			log.Fatalf("Failed to create request: %v", err)
		}

		if resolvedToken != "" {
			req.Header.Set(api.HeaderMeshAuthentication, "Bearer "+resolvedToken)
		}

		streamClient := &http.Client{
			Transport: baseTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := streamClient.Do(req)
		if err != nil {
			log.Fatalf("Request failed: %v", err)
		}
		defer func() {
			if err := resp.Body.Close(); err != nil {
				log.Printf("Failed to close response body: %v", err)
			}
		}()

		if resp.StatusCode != http.StatusOK {
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			log.Fatalf("Discovery failed with status: %d, error: %s", resp.StatusCode, string(bodyBytes))
		}

		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}

			if strings.HasPrefix(line, "data:") {
				dataContent := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				fmt.Println(formatOutput(dataContent, *prettyOpt))
			} else if strings.HasPrefix(line, "event:") {
				fmt.Printf("[%s]\n", strings.TrimSpace(strings.TrimPrefix(line, "event:")))
			}
		}
		if err := scanner.Err(); err != nil {
			if ctx.Err() != nil {
				return // Context canceled
			}
			log.Fatalf("Failed to read stream: %v", err)
		}
		return
	}

	// Create MCP client
	client := mcp.NewClient(&mcp.Implementation{
		Name:    "mcp-test-client",
		Version: version.String(),
	}, nil)

	// Connect to server using the URL
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	var mcpTransport mcp.Transport = &mcp.StreamableClientTransport{
		Endpoint:   *serverURL,
		HTTPClient: &http.Client{Transport: baseTransport, CheckRedirect: noRedirect},
	}
	if resolvedToken != "" {
		mcpTransport = &mcp.StreamableClientTransport{
			Endpoint: *serverURL,
			HTTPClient: &http.Client{
				CheckRedirect: noRedirect,
				Transport: &authTransport{
					token:      resolvedToken,
					underlying: baseTransport,
				},
			},
		}
	}
	var session *mcp.ClientSession
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		session, err = client.Connect(ctx, mcpTransport, nil)
		if err == nil {
			break
		}
		log.Printf("Connection attempt %d failed: %v. Retrying in 500ms...", attempt, err)
		select {
		case <-ctx.Done():
			log.Fatalf("Context cancelled during connection: %v", ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
	if err != nil {
		log.Fatalf("Failed to connect after 5 attempts: %v", err)
	}
	defer func() {
		if err := session.Close(); err != nil {
			log.Printf("Failed to close session: %v", err)
		}
	}()

	if *listTools || *toolName == "" {
		tools, err := session.ListTools(ctx, &mcp.ListToolsParams{})
		if err != nil {
			log.Fatalf("ListTools failed: %v", err)
		}
		for _, t := range tools.Tools {
			fmt.Printf("%s\t%s\n", t.Name, t.Description)
		}
		return
	}

	var args map[string]any
	if *toolArgs != "" {
		if err := json.Unmarshal([]byte(*toolArgs), &args); err != nil {
			log.Fatalf("Failed to parse args: %v", err)
		}
	}

	// Call tool
	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      *toolName,
		Arguments: args,
	})
	if err != nil {
		log.Fatalf("CallTool failed: %v", err)
	}

	for _, content := range result.Content {
		if textContent, ok := content.(*mcp.TextContent); ok {
			fmt.Println(formatOutput(textContent.Text, *prettyOpt))
		}
	}
}

// stdoutIsTerminal reports whether stdout is an interactive terminal, so human
// invocations get indented JSON by default while pipes, jq and test harnesses
// keep single-line JSON.
func stdoutIsTerminal() bool {
	return isTerminal(os.Stdout)
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fd := f.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// formatOutput indents JSON objects and arrays when pretty is true, leaving
// plain-text tool outputs, usage hints and malformed fragments untouched.
func formatOutput(text string, pretty bool) string {
	if !pretty {
		return text
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return text
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(trimmed), "", "  "); err != nil {
		return text
	}
	return buf.String()
}

type authTransport struct {
	token      string
	underlying http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Clone request to avoid mutating original request if shared/retried
	reqCopy := req.Clone(req.Context())
	reqCopy.Header.Set(api.HeaderMeshAuthentication, "Bearer "+t.token)
	return t.underlying.RoundTrip(reqCopy)
}
