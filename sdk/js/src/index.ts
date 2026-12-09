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

export { AgentMesh, CredentialRetiredError, NotEnrolledError, type AgentMeshOptions, type ControlPlaneSync, type EnrollOptions, type JwtSource } from "./mesh.ts";
export { Identity, canonicalPeerId, peerIdFromPublicKey, libp2pPublicKey, verifyEd25519 } from "./identity.ts";
export {
  ControlPlaneClient,
  ControlPlaneError,
  EnrollmentRejectedError,
  InsecureControlPlaneURLError,
  KeysNotTrustedError,
  ROLE_NODE,
  validateControlPlaneURL,
  verifyKeysResponse,
  type ControlPlaneClientOptions,
  type Enrollment,
  type EnrollBootstrapParams,
  type PolicyRulesParams,
  type RegisterParams,
  type RefreshParams,
  type RefreshResult,
} from "./controlplane.ts";
export {
  attenuateCredential,
  credentialFromJSON,
  credentialTimeToLiveSeconds,
  credentialToJSON,
  decodeAuthResponse,
  encodeAuthFrame,
  sealCredential,
  withCredentialMethods,
  type MeshCredential,
} from "./credential.ts";
export {
  egressChallenge,
  enrollChallenge,
  enrollStatusChallenge,
  policiesChallenge,
  refreshChallenge,
  registerChallenge,
  revocationsChallenge,
} from "./challenges.ts";
export {
  CONNECT_TIMEOUT_MS,
  DEFAULT_ROUTERS,
  JOIN_TIMEOUT_MS,
  MeshSession,
  ROUTER_REDIAL_BACKOFFS_MS,
  candidatesFromRouterInfos,
  selectRouters,
  type AdmittedRouter,
  type DiscoveredProvider,
  type JoinOptions,
  type Peer,
  type RouterCandidate,
  type SelectRoutersOptions,
  type ToolCallResult,
} from "./session.ts";
export {
  BiscuitVerificationError,
  NotABiscuitError,
  ROLE_ROUTER,
  attenuateBiscuit,
  requireRole,
  sealBiscuit,
  sealBiscuitForWire,
  verifyPeerBiscuit,
  type VerifiedBiscuit,
} from "./biscuit.ts";
export {
  decodeTARBlockPayload,
  effectiveTARExpiration,
  encodeTARBlockFact,
  encodeTARBlockPayload,
  parseTARBlockSource,
  validateHTTPGrantPath,
  validateServicePattern,
  validateTaskAuthorizationRule,
  validateTaskRule,
} from "./tar.ts";
export {
  ACP_PROTOCOL,
  AUTH_PROTOCOL,
  GOAWAY_MAX_RETRY_AFTER_MS,
  GOAWAY_PROTOCOL,
  GOAWAY_STREAM_TIMEOUT_MS,
   MAX_GOAWAY_MESSAGE_BYTES,
  MCP_PROTOCOL,
  ROUTER_SHUN_DURATION_MS,
  AuthRejectedError,
  authenticateWithPeer,
  clampGoAwayRetryAfterMs,
  goAwayReasonName,
  goAwayStreamHandler,
  type GoAwayServerOptions,
} from "./auth.ts";
export { createMeshHost, type MeshHost, type MeshHostOptions } from "./host.ts";
export { DIRECTORY_PROTOCOL, DirectoryError, isServiceType, parseServiceTarget, serviceKey, type ServiceType } from "./discovery.ts";
export { LabelsNotSatisfiedError, StreamTransport, openMCPSession, requireEgressLabels, requireLabels, type MCPSession, type MCPSessionOptions } from "./mcp.ts";
export {
  ACPStream,
  MAX_ACP_LINE_BYTES,
  normalizeACPServiceTarget,
  openACPStream,
  type ACPStreamOptions,
} from "./acp.ts";
export {
  AGENT_CARD_PATH,
  HTTP_PROTOCOL,
  MESH_PATH_PREFIX,
  fetchOverStream,
  httpRequestOverStream,
  meshHTTPTarget,
  meshURL,
  rewriteAgentCard,
  splitMeshURL,
  type HTTPRequestOptions,
  type HTTPResponse,
  type HTTPStreamOptions,
} from "./libp2p-http.ts";
export type { StateStore } from "./platform/types.ts";
export { BanSet, EVENT_FRESHNESS_MS, GOSSIP_EVENTS_TOPIC, verifyMeshEvent, type VerifiedMeshEvent } from "./sync.ts";
