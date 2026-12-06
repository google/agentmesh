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

// The server side of /mesh/auth/1.0.0, for the tests' fake routers and
// providers. A member answers no handshake, so the SDK does not ship it.

import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import type { Connection, Stream, StreamHandler } from "@libp2p/interface";
import { lpStream } from "@libp2p/utils";
import { AUTH_HANDSHAKE_TIMEOUT_MS, MAX_AUTH_FRAME_BYTES } from "./auth.ts";
import { BiscuitVerificationError, verifyPeerBiscuit, type VerifiedBiscuit } from "./biscuit.ts";
import { AuthFrameSchema, AuthResponseSchema } from "./gen/agentmesh_pb.ts";

export interface AuthServerOptions {
  /** This peer's current biscuit, read per handshake so a refresh takes effect. */
  ownBiscuit(): Uint8Array;
  trustedKeys(): Uint8Array[];
  /** Called with every peer that passes. */
  onAuthenticated?(peerId: string, verified: VerifiedBiscuit): void;
}

/** Options for libp2p.handle() so the handshake also runs over relayed connections. */
export const AUTH_HANDLER_OPTIONS = { runOnLimitedConnection: true };

/**
 * Server side of /mesh/auth/1.0.0, mirroring agentmesh-node's HandleAuthHandshake:
 * verify the caller's biscuit against the control plane keys and its
 * connection peer ID, then answer with our own. A failed verification gets
 * no answer, only a closed stream, as on the Go side.
 */
export function authStreamHandler(options: AuthServerOptions): StreamHandler {
  return async (stream: Stream, connection: Connection) => {
    const peerId = connection.remotePeer.toString();
    const signal = AbortSignal.timeout(AUTH_HANDSHAKE_TIMEOUT_MS);
    try {
      const lp = lpStream(stream, { maxDataLength: MAX_AUTH_FRAME_BYTES });
      const frame = fromBinary(AuthFrameSchema, (await lp.read({ signal })).subarray());
      let verified: VerifiedBiscuit;
      try {
        verified = await verifyPeerBiscuit(frame.biscuit, peerId, options.trustedKeys());
      } catch (err) {
        if (err instanceof BiscuitVerificationError) {
          stream.log?.("auth handshake from %s refused: %s", peerId, err.message);
          return;
        }
        throw err;
      }
      options.onAuthenticated?.(peerId, verified);
      await lp.write(toBinary(AuthResponseSchema, create(AuthResponseSchema, { success: true, biscuit: options.ownBiscuit() })), { signal });
    } finally {
      await stream.close().catch(() => stream.abort(new Error("auth stream close failed")));
    }
  };
}
