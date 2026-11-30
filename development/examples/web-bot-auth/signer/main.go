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

// Command signer is an Envoy external processor that signs each request an
// egress node forwards with Web Bot Auth (HTTP Message Signatures, RFC 9421,
// per draft-ietf-webbotauth-httpsig-protocol). An egress destination runs it
// as an ext_proc inspector, so the operator's signing key stays with the
// processor and the destination's credential broker stays free for the
// Authorization the site needs.
//
//	signer -generate-key key.pem
//	signer -key key.pem -directory
//	signer -key key.pem -signature-agent https://agents.example/.well-known/http-message-signatures-directory
package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "signer:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("signer", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:9002", "host:port or unix:/path to serve ext_proc on")
	keyPath := fs.String("key", "", "PKCS#8 PEM file holding the Ed25519 signing key")
	agent := fs.String("signature-agent", "", "https URL of the key directory, sent in Signature-Agent")
	label := fs.String("label", "sig1", "signature label")
	validity := fs.Duration("validity", time.Minute, "how long a signature stays valid (at most 24h)")
	genKey := fs.String("generate-key", "", "write a new Ed25519 key to this file and exit")
	printDir := fs.Bool("directory", false, "print the key directory (JWKS) for -key and exit")
	verbose := fs.Bool("v", false, "log every signed request")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *genKey != "" {
		return generateKey(*genKey)
	}
	if *keyPath == "" {
		return errors.New("-key is required")
	}
	key, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	if *printDir {
		out, err := directory(key.Public().(ed25519.PublicKey))
		if err != nil {
			return err
		}
		_, err = fmt.Println(string(out))
		return err
	}

	s, err := newSigner(key, *agent, *label, *validity)
	if err != nil {
		return err
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	ln, err := listenOn(*listen)
	if err != nil {
		return err
	}
	srv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(srv, &processor{signer: s, log: logger})

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		srv.GracefulStop()
	}()

	// The banner names the key file, never its content.
	logger.Info("serving ext_proc", "listen", *listen, "key", *keyPath, "keyid", s.keyID,
		"signature_agent", s.signatureAgent, "validity", s.validity)
	return srv.Serve(ln)
}

func listenOn(addr string) (net.Listener, error) {
	if path, ok := strings.CutPrefix(addr, "unix:"); ok {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return net.Listen("unix", path)
	}
	return net.Listen("tcp", addr)
}
