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
	"errors"
	"io"
	"log/slog"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

// processor answers every ext_proc message. On request headers it adds the
// three Web Bot Auth headers; every other phase continues unchanged.
type processor struct {
	extprocv3.UnimplementedExternalProcessorServer
	signer *signer
	log    *slog.Logger
}

func (p *processor) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		resp := p.handle(req)
		if err := stream.Send(resp); err != nil {
			return err
		}
		if resp.GetImmediateResponse() != nil {
			return nil
		}
	}
}

func (p *processor) handle(req *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
	cont := &extprocv3.CommonResponse{Status: extprocv3.CommonResponse_CONTINUE}
	switch r := req.GetRequest().(type) {
	case *extprocv3.ProcessingRequest_RequestHeaders:
		return p.signRequest(r.RequestHeaders)
	case *extprocv3.ProcessingRequest_RequestBody:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{Response: cont}}}
	case *extprocv3.ProcessingRequest_ResponseHeaders:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{Response: cont}}}
	case *extprocv3.ProcessingRequest_ResponseBody:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{Response: cont}}}
	case *extprocv3.ProcessingRequest_RequestTrailers:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestTrailers{RequestTrailers: &extprocv3.TrailersResponse{}}}
	case *extprocv3.ProcessingRequest_ResponseTrailers:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseTrailers{ResponseTrailers: &extprocv3.TrailersResponse{}}}
	default:
		p.log.Warn("refused request: unknown ext_proc message")
		return refuse("unknown ext_proc message")
	}
}

// signRequest signs for :authority, the destination name the egress node
// sends. Any Signature, Signature-Input or Signature-Agent the caller set is
// replaced, so a site sees the operator's signature only.
func (p *processor) signRequest(h *extprocv3.HttpHeaders) *extprocv3.ProcessingResponse {
	var authority string
	for _, hv := range h.GetHeaders().GetHeaders() {
		if hv.GetKey() == ":authority" {
			authority = hv.GetValue()
			if authority == "" {
				authority = string(hv.GetRawValue())
			}
		}
	}
	signed, err := p.signer.sign(authority)
	if err != nil {
		p.log.Warn("refused request: not signed", "authority", authority, "err", err)
		return refuse("web bot auth signing failed")
	}
	p.log.Debug("signed request", "authority", authority, "keyid", p.signer.keyID)
	set := func(k, v string) *corev3.HeaderValueOption {
		return &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: k, Value: v},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		}
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extprocv3.HeadersResponse{
				Response: &extprocv3.CommonResponse{
					Status: extprocv3.CommonResponse_CONTINUE,
					HeaderMutation: &extprocv3.HeaderMutation{
						SetHeaders: []*corev3.HeaderValueOption{
							set("Signature-Agent", signed.SignatureAgent),
							set("Signature-Input", signed.SignatureInput),
							set("Signature", signed.Signature),
						},
					},
				},
			},
		},
	}
}

// refuse fails the request closed: an unsigned request would reach the site
// as an unidentified bot.
func refuse(details string) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				Status:  &typev3.HttpStatus{Code: typev3.StatusCode_BadGateway},
				Body:    []byte(details + "\n"),
				Details: details,
			},
		},
	}
}
