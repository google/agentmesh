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
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/google/agentmesh/api"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"go.etcd.io/bbolt"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("Usage: gen_db <db_path>")
	}
	dbPath := os.Args[1]

	err := os.MkdirAll(filepath.Dir(dbPath), 0700)
	if err != nil {
		log.Fatal(err)
	}

	db, err := bbolt.Open(dbPath, 0600, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	nodePriv, nodePub, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	nodePeerID, err := peer.IDFromPublicKey(nodePub)
	if err != nil {
		log.Fatal(err)
	}
	nodePrivBytes, err := libp2pcrypto.MarshalPrivateKey(nodePriv)
	if err != nil {
		log.Fatal(err)
	}

	builder := biscuit.NewBuilder(priv)
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactNode,
		IDs:  []biscuit.Term{biscuit.String(nodePeerID.String())},
	}}); err != nil {
		log.Fatal(err)
	}
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactRole,
		IDs:  []biscuit.Term{biscuit.String(api.RoleNode)},
	}}); err != nil {
		log.Fatal(err)
	}
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{
		Name: api.FactExpiration,
		IDs:  []biscuit.Term{biscuit.Date(time.Now().Add(24 * time.Hour))},
	}}); err != nil {
		log.Fatal(err)
	}
	tok, err := builder.Build()
	if err != nil {
		log.Fatal(err)
	}
	biscuitBytes, err := tok.Serialize()
	if err != nil {
		log.Fatal(err)
	}
	addrsData, err := json.Marshal([]string{"/ip4/127.0.0.1/tcp/4002/p2p/QmYyQSo1sn1GjUuQwca9AdvV8Zeyvmxrww8dDnewPrfJs9"})
	if err != nil {
		log.Fatal(err)
	}

	err = db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("identity"))
		if err != nil {
			return err
		}
		if err := b.Put([]byte("node_private_key"), nodePrivBytes); err != nil {
			return err
		}
		if err := b.Put([]byte("identity_biscuit"), biscuitBytes); err != nil {
			return err
		}
		if err := b.Put([]byte("control_plane_public_key"), pub); err != nil {
			return err
		}
		if err := b.Put([]byte("router_addresses"), addrsData); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
}
