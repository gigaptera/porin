export interface Env {
  PORIN_RELAY: DurableObjectNamespaceLike;
  ALLOWED_MAC_IDS?: string;
  ALLOWED_CLIENT_IDS?: string;
  APPLE_TEAM_ID?: string;
  BUNDLE_ID?: string;
}

export interface DurableObjectIdLike {
  toString(): string;
}

export interface DurableObjectStubLike {
  fetch(request: Request): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): DurableObjectIdLike;
  get(id: DurableObjectIdLike, options?: { locationHint?: string }): DurableObjectStubLike;
}

export type RelayMode = "session" | "pair";

export interface RelayAttachment {
  role: "mac" | "ios";
  mode: RelayMode;
  clientPub: string;
  peerPub: string;
  connectedAt: number;
  pairAttemptId?: string;
  pairExpiresAtMs?: number;
}

export interface RelayDurableObjectStorageLike {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete?(key: string | string[]): Promise<boolean | number>;
  list?<T = unknown>(options?: { prefix?: string; limit?: number; startAfter?: string }): Promise<Map<string, T>>;
  getAlarm?(): Promise<number | null>;
  setAlarm?(scheduledTime: number | Date): Promise<void>;
  deleteAlarm?(): Promise<void>;
}

export interface RelayWebSocketLike {
  send(data: string | ArrayBuffer | ArrayBufferView): void;
  close(code?: number, reason?: string): void;
  serializeAttachment(attachment: RelayAttachment): void;
  deserializeAttachment(): RelayAttachment | null;
}

export interface RelayDurableObjectStateLike {
  acceptWebSocket(ws: RelayWebSocketLike, tags?: string[]): void;
  getWebSockets(tag?: string): RelayWebSocketLike[];
  setWebSocketAutoResponse?(pair: unknown): void;
  storage?: RelayDurableObjectStorageLike;
}

export type UpgradeResponseFactory = (clientSocket: RelayWebSocketLike) => Response;

const SAFE_PARAM_RE = /^[A-Za-z0-9_-]{1,64}$/;
const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
const MAX_CLOCK_SKEW_SECONDS = 60;
const MAX_ACTIVE_NONCES = 256;
const CF_STORAGE_LIST_PAGE_LIMIT = 256;
const CF_STORAGE_DELETE_BATCH_LIMIT = 128;
const MAX_CONCURRENT_PAIR_IOS = 1;
const PAIR_ATTEMPT_TTL_MS = 300_000;

type NonceConsumptionResult = "accepted" | "replayed" | "rate_limited";

export function signatureExclusiveDeadlineMs(tsSec: number): number {
  return (tsSec + MAX_CLOCK_SKEW_SECONDS + 1) * 1000;
}

export function isTimestampWithinWindow(tsSec: number, nowMs: number = Date.now()): boolean {
  const nowSec = Math.floor(nowMs / 1000);
  return Number.isSafeInteger(tsSec) && Math.abs(nowSec - tsSec) <= MAX_CLOCK_SKEW_SECONDS;
}

export function base64UrlToBytes(input: string): Uint8Array | null {
  if (!input || !/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  try {
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

export function parseAllowlist(raw: string | undefined): Set<string> {
  const result = new Set<string>();
  if (!raw) return result;
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (trimmed.length > 0) {
      result.add(trimmed);
    }
  }
  return result;
}

export async function verifyEd25519Signature(
  rawPublicKey: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array
): Promise<boolean> {
  if (rawPublicKey.byteLength !== 32 || signature.byteLength !== 64) {
    return false;
  }
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      rawPublicKey as BufferSource,
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify(
      "Ed25519",
      key,
      signature as BufferSource,
      message as BufferSource
    );
  } catch {
    return false;
  }
}

export function buildAASAJson(env: Env): string {
  const teamId = (env.APPLE_TEAM_ID ?? "").trim();
  const bundleId = (env.BUNDLE_ID ?? "com.gigaptera.porin").trim();
  const appId = teamId ? `${teamId}.${bundleId}` : bundleId;

  return JSON.stringify(
    {
      applinks: {
        details: [
          {
            appIDs: [appId],
            components: [
              {
                "/": "/r/*",
                comment: "porin handoff link",
              },
            ],
          },
        ],
      },
    },
    null,
    2
  );
}

export function buildFallbackHtml(macShort: string, reqId: string): string {
  const deepLink = `porin://r/${macShort}/${reqId}`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="referrer" content="no-referrer" />
  <title>porin</title>
  <style>
    :root { color-scheme: light dark; }
    body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; padding: 32px 20px; text-align: center; color: #111; background: #fff; }
    .btn { display: inline-block; margin-top: 20px; padding: 14px 24px; border-radius: 12px; background: #111; color: #fff; text-decoration: none; font-weight: 600; }
    .muted { color: #666; font-size: 14px; }
    @media (prefers-color-scheme: dark) {
      body { color: #f5f5f7; background: #0c0c0e; }
      .btn { background: #f5f5f7; color: #111; }
      .muted { color: #a1a1aa; }
    }
  </style>
</head>
<body>
  <h1>porin</h1>
  <p class="muted">Open this handoff in the porin app on your iPhone.</p>
  <a class="btn" href="${deepLink}">Open in porin</a>
</body>
</html>`;
}

export async function handleRequest(
  request: Request,
  env: Env,
  nowMs: number = Date.now()
): Promise<Response> {
  const url = new URL(request.url);

  if (request.method === "GET" && url.pathname === "/.well-known/apple-app-site-association") {
    return new Response(buildAASAJson(env), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "public, max-age=3600",
      },
    });
  }

  if (request.method === "GET" && url.pathname.startsWith("/r/")) {
    const segments = url.pathname.slice(3).split("/");
    if (segments.length !== 2) {
      return new Response("Bad Request", { status: 400 });
    }
    const [macShort, reqId] = segments;
    if (!SAFE_PARAM_RE.test(macShort) || !SAFE_PARAM_RE.test(reqId)) {
      return new Response("Invalid Parameters", { status: 400 });
    }

    return new Response(buildFallbackHtml(macShort, reqId), {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  if (request.method === "GET" && url.pathname === "/v1/ws") {
    const allowedMacs = parseAllowlist(env.ALLOWED_MAC_IDS);
    // Fail-closed: refuse ALL relay WebSocket traffic unless ALLOWED_MAC_IDS is explicitly populated.
    if (allowedMacs.size === 0) {
      return Response.json({ error: "ALLOWED_MAC_IDS is not configured" }, { status: 403 });
    }

    const role = url.searchParams.get("role") ?? "";
    const macPub = url.searchParams.get("macPub") ?? "";
    const clientPub = url.searchParams.get("clientPub") ?? "";
    const mode = url.searchParams.get("mode") ?? "";
    const peerPub = url.searchParams.get("peerPub") ?? "";
    const pairAttempt = url.searchParams.get("pairAttempt") ?? "";
    const nonce = url.searchParams.get("nonce") ?? "";
    const tsRaw = url.searchParams.get("ts") ?? "";
    const sigRaw = url.searchParams.get("sig") ?? "";

    if (role !== "mac" && role !== "ios") {
      return Response.json({ error: "invalid role" }, { status: 403 });
    }
    if (mode !== "session" && mode !== "pair") {
      return Response.json({ error: "invalid mode" }, { status: 403 });
    }
    if (!NONCE_RE.test(nonce)) {
      return Response.json({ error: "invalid nonce" }, { status: 403 });
    }
    if (!allowedMacs.has(macPub)) {
      return Response.json({ error: "unauthorized mac" }, { status: 403 });
    }
    if (role === "mac" && clientPub !== macPub) {
      return Response.json({ error: "mac clientPub mismatch" }, { status: 403 });
    }

    if (mode === "session") {
      if (pairAttempt !== "") {
        return Response.json({ error: "pairAttempt disallowed in session mode" }, { status: 403 });
      }
      const peerBytes = base64UrlToBytes(peerPub);
      if (!peerBytes || peerBytes.byteLength !== 32) {
        return Response.json({ error: "missing or invalid peerPub for session mode" }, { status: 403 });
      }
      if (role === "ios" && peerPub !== macPub) {
        return Response.json({ error: "ios peerPub must match macPub" }, { status: 403 });
      }
      if (role === "mac" && peerPub === macPub) {
        return Response.json({ error: "mac peerPub must identify paired peer" }, { status: 403 });
      }
    } else {
      if (!SAFE_PARAM_RE.test(pairAttempt)) {
        return Response.json({ error: "missing or invalid pairAttempt" }, { status: 403 });
      }
      if (role === "mac" && peerPub !== "") {
        return Response.json({ error: "mac pairing socket must leave peerPub empty" }, { status: 403 });
      }
      if (role === "ios" && peerPub !== macPub) {
        return Response.json({ error: "ios pairing peerPub must match macPub" }, { status: 403 });
      }
    }

    const allowedClients = parseAllowlist(env.ALLOWED_CLIENT_IDS);
    if (role === "ios" && allowedClients.size > 0 && !allowedClients.has(clientPub)) {
      return Response.json({ error: "unauthorized client" }, { status: 403 });
    }

    if (!/^\d+$/.test(tsRaw)) {
      return Response.json({ error: "invalid timestamp" }, { status: 403 });
    }
    const tsSec = Number(tsRaw);
    if (!isTimestampWithinWindow(tsSec, nowMs)) {
      return Response.json({ error: "timestamp out of window" }, { status: 403 });
    }

    const clientPubBytes = base64UrlToBytes(clientPub);
    const sigBytes = base64UrlToBytes(sigRaw);
    if (!clientPubBytes || !sigBytes) {
      return Response.json({ error: "malformed credentials" }, { status: 403 });
    }

    let canonicalStr = `porin-ws-v1\n${role}\n${macPub}\n${clientPub}\n${mode}\n${peerPub}\n${nonce}\n${tsRaw}`;
    if (mode === "pair") {
      canonicalStr += `\n${pairAttempt}`;
    }
    const canonical = new TextEncoder().encode(canonicalStr);
    const sigOk = await verifyEd25519Signature(clientPubBytes, sigBytes, canonical);
    if (!sigOk) {
      return Response.json({ error: "invalid signature" }, { status: 403 });
    }

    const doId = env.PORIN_RELAY.idFromName(macPub);
    const stub = env.PORIN_RELAY.get(doId, { locationHint: "apac" });
    return await stub.fetch(request);
  }

  return new Response("Not Found", { status: 404 });
}

function defaultUpgradeResponse(clientSocket: RelayWebSocketLike): Response {
  return new Response(null, {
    status: 101,
    webSocket: clientSocket,
  } as unknown as ResponseInit);
}

/**
 * Stateless WebSocket Hibernation relay Durable Object.
 * Holds ZERO JS instance-field state for peers; reconstructs routing exclusively
 * from `ctx.getWebSockets(tag)` and `ws.deserializeAttachment()`.
 */
export class PorinRelayDO {
  private readonly ctx: RelayDurableObjectStateLike;
  private readonly upgradeResponse: UpgradeResponseFactory;
  private readonly nowProvider: () => number;
  private readonly seenNonces = new Map<string, number>();

  constructor(
    ctx: RelayDurableObjectStateLike,
    _env: Env,
    upgradeResponse: UpgradeResponseFactory = defaultUpgradeResponse,
    nowProvider: () => number = Date.now
  ) {
    this.ctx = ctx;
    this.upgradeResponse = upgradeResponse;
    this.nowProvider = nowProvider;
    this.configureAutoResponse();
  }

  private configureAutoResponse(): void {
    const AutoRespCtor = (
      globalThis as unknown as {
        WebSocketRequestResponsePair?: new (req: string, resp: string) => unknown;
      }
    ).WebSocketRequestResponsePair;
    if (AutoRespCtor && this.ctx.setWebSocketAutoResponse) {
      this.ctx.setWebSocketAutoResponse(new AutoRespCtor("ping", "pong"));
    }
  }

  private async pruneAndCountActiveDurableNonces(
    storage: RelayDurableObjectStorageLike,
    nowMs: number
  ): Promise<number> {
    if (!storage.list || !storage.delete) {
      return 0;
    }
    let activeCount = 0;
    const expiredKeys: string[] = [];
    let cursor: string | undefined = undefined;

    while (true) {
      const entries = await storage.list<number>({
        prefix: "nonce:",
        limit: CF_STORAGE_LIST_PAGE_LIMIT,
        ...(cursor !== undefined ? { startAfter: cursor } : {}),
      });
      if (entries.size === 0) {
        break;
      }
      let lastKey: string | undefined;
      for (const [k, exp] of entries.entries()) {
        lastKey = k;
        if (typeof exp !== "number" || exp <= nowMs) {
          expiredKeys.push(k);
        } else {
          activeCount += 1;
        }
      }
      if (entries.size < CF_STORAGE_LIST_PAGE_LIMIT || lastKey === undefined) {
        break;
      }
      cursor = lastKey;
    }

    for (let i = 0; i < expiredKeys.length; i += CF_STORAGE_DELETE_BATCH_LIMIT) {
      await storage.delete(expiredKeys.slice(i, i + CF_STORAGE_DELETE_BATCH_LIMIT));
    }
    return activeCount;
  }

  private async consumeNonceOnce(
    nonce: string,
    nowMs: number,
    expiresAtMs: number
  ): Promise<NonceConsumptionResult> {
    if (this.ctx.storage) {
      const storageKey = `nonce:${nonce}`;
      const existing = await this.ctx.storage.get<number>(storageKey);
      if (typeof existing === "number" && existing > nowMs) {
        return "replayed";
      }

      if (this.ctx.storage.list && this.ctx.storage.delete) {
        const activeCount = await this.pruneAndCountActiveDurableNonces(this.ctx.storage, nowMs);
        if (activeCount >= MAX_ACTIVE_NONCES) {
          return "rate_limited";
        }
      }

      await this.ctx.storage.put(storageKey, expiresAtMs);
      return "accepted";
    }

    for (const [key, exp] of this.seenNonces.entries()) {
      if (exp <= nowMs) {
        this.seenNonces.delete(key);
      }
    }
    const existing = this.seenNonces.get(nonce);
    if (existing !== undefined && existing > nowMs) {
      return "replayed";
    }
    if (this.seenNonces.size >= MAX_ACTIVE_NONCES) {
      return "rate_limited";
    }
    this.seenNonces.set(nonce, expiresAtMs);
    return "accepted";
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const role = url.searchParams.get("role");
    const mode = url.searchParams.get("mode");
    const clientPub = url.searchParams.get("clientPub");
    const peerPub = url.searchParams.get("peerPub") ?? "";
    const nonce = url.searchParams.get("nonce") ?? "";
    const tsRaw = url.searchParams.get("ts") ?? "";

    if (
      (role !== "mac" && role !== "ios") ||
      (mode !== "session" && mode !== "pair") ||
      !clientPub ||
      !NONCE_RE.test(nonce) ||
      !/^\d+$/.test(tsRaw)
    ) {
      return new Response("Bad Request", { status: 400 });
    }

    const tsSec = Number(tsRaw);
    const nowMs = this.nowProvider();
    if (!isTimestampWithinWindow(tsSec, nowMs)) {
      return Response.json({ error: "timestamp out of window" }, { status: 403 });
    }

    const modeTag = `mode:${mode}`;
    const roleTag = `role:${role}`;
    const pairAttempt = url.searchParams.get("pairAttempt") ?? "";
    let pairAttachmentId: string | undefined;
    let pairExpiresAtMs: number | undefined;

    if (mode === "pair") {
      if (!SAFE_PARAM_RE.test(pairAttempt)) {
        return new Response("Missing or invalid pairAttempt", { status: 400 });
      }
      // Prune expired pairing sockets first so dead phones never linger at 409.
      for (const existing of this.ctx.getWebSockets(modeTag)) {
        const att = existing.deserializeAttachment();
        if (att && att.mode === "pair" && (att.pairExpiresAtMs ?? 0) <= nowMs) {
          try {
            existing.close(4005, "Pairing attempt expired");
          } catch {
            // Ignore already-closed sockets
          }
        }
      }

      if (role === "mac") {
        pairAttachmentId = pairAttempt;
        pairExpiresAtMs = nowMs + PAIR_ATTEMPT_TTL_MS;
      } else {
        let matchingMacAtt: RelayAttachment | null = null;
        for (const existing of this.ctx.getWebSockets(modeTag)) {
          const att = existing.deserializeAttachment();
          if (
            att &&
            att.mode === "pair" &&
            att.role === "mac" &&
            att.pairAttemptId === pairAttempt &&
            (att.pairExpiresAtMs ?? 0) > nowMs
          ) {
            matchingMacAtt = att;
            break;
          }
        }
        if (!matchingMacAtt) {
          return Response.json({ error: "no active matching pairing attempt" }, { status: 409 });
        }

        let activePairPhones = 0;
        for (const existing of this.ctx.getWebSockets(modeTag)) {
          const att = existing.deserializeAttachment();
          if (!att || att.mode !== "pair" || att.role !== "ios") continue;
          if (att.pairAttemptId === pairAttempt && att.clientPub !== clientPub) {
            activePairPhones += 1;
          }
        }
        if (activePairPhones >= MAX_CONCURRENT_PAIR_IOS) {
          return Response.json({ error: "pairing channel busy" }, { status: 409 });
        }
        pairAttachmentId = pairAttempt;
        pairExpiresAtMs = matchingMacAtt.pairExpiresAtMs ?? nowMs + PAIR_ATTEMPT_TTL_MS;
      }
    }

    const PairCtor = (
      globalThis as unknown as {
        WebSocketPair?: new () => { 0: RelayWebSocketLike; 1: RelayWebSocketLike };
      }
    ).WebSocketPair;
    if (!PairCtor) {
      return new Response("WebSocketPair unavailable", { status: 500 });
    }

    const expiresAtMs = Math.max(nowMs + 1, signatureExclusiveDeadlineMs(tsSec));
    const nonceResult = await this.consumeNonceOnce(nonce, nowMs, expiresAtMs);
    if (nonceResult === "replayed") {
      return Response.json({ error: "replayed admission nonce" }, { status: 403 });
    }
    if (nonceResult === "rate_limited") {
      return Response.json({ error: "too many active admission nonces" }, { status: 429 });
    }

    if (mode === "pair") {
      if (role === "mac") {
        // Issuing a new Mac pairing listener retires all older pair-mode sockets immediately.
        for (const existing of this.ctx.getWebSockets(modeTag)) {
          try {
            existing.close(4003, "Superseded by newer pairing attempt");
          } catch {
            // Ignore already-closed sockets
          }
        }
      } else {
        for (const existing of this.ctx.getWebSockets(modeTag)) {
          const att = existing.deserializeAttachment();
          if (att && att.mode === "pair" && att.role === "ios" && att.pairAttemptId !== pairAttempt) {
            try {
              existing.close(4003, "Stale pairing attempt retired");
            } catch {
              // Ignore already-closed sockets
            }
          }
        }
      }
    }

    if (!(mode === "pair" && role === "mac")) {
      for (const existing of this.ctx.getWebSockets(modeTag)) {
        const att = existing.deserializeAttachment();
        if (att && att.role === role && att.clientPub === clientPub && att.peerPub === peerPub) {
          try {
            existing.close(4001, "Replaced by newer session");
          } catch {
            // Ignore already-closed stale sockets
          }
        }
      }
    }

    const pair = new PairCtor();
    const client = pair[0];
    const server = pair[1];

    this.ctx.acceptWebSocket(server, [modeTag, roleTag]);
    const attachment: RelayAttachment = {
      role,
      mode,
      clientPub,
      peerPub,
      connectedAt: nowMs,
      ...(pairAttachmentId ? { pairAttemptId: pairAttachmentId, pairExpiresAtMs } : {}),
    };
    server.serializeAttachment(attachment);
    if (mode === "pair" && role === "mac" && pairExpiresAtMs !== undefined && this.ctx.storage?.setAlarm) {
      await this.ctx.storage.setAlarm(pairExpiresAtMs);
    }

    return this.upgradeResponse(client);
  }

  async alarm(): Promise<void> {
    const nowMs = this.nowProvider();
    let nextExpiryMs: number | null = null;
    for (const sock of this.ctx.getWebSockets("mode:pair")) {
      const att = sock.deserializeAttachment();
      const exp = att?.pairExpiresAtMs ?? 0;
      if (!att || att.mode !== "pair" || exp <= nowMs) {
        try {
          sock.close(4005, "Pairing attempt expired");
        } catch {
          // Ignore already-closed sockets
        }
      } else if (nextExpiryMs === null || exp < nextExpiryMs) {
        nextExpiryMs = exp;
      }
    }
    if (nextExpiryMs !== null && this.ctx.storage?.setAlarm) {
      await this.ctx.storage.setAlarm(nextExpiryMs);
    } else if (nextExpiryMs === null && this.ctx.storage?.deleteAlarm) {
      await this.ctx.storage.deleteAlarm();
    }
  }

  async webSocketMessage(ws: RelayWebSocketLike, message: string | ArrayBuffer): Promise<void> {
    const attachment = ws.deserializeAttachment();
    if (!attachment) {
      ws.close(4002, "Missing attachment");
      return;
    }
    const nowMs = this.nowProvider();
    if (attachment.mode === "pair" && (attachment.pairExpiresAtMs ?? 0) <= nowMs) {
      try {
        ws.close(4005, "Pairing attempt expired");
      } catch {
        // Ignore already-closed sockets
      }
      return;
    }

    const candidates = this.ctx.getWebSockets(`mode:${attachment.mode}`);
    for (const peer of candidates) {
      if (peer === ws) continue;
      const peerAtt = peer.deserializeAttachment();
      if (!peerAtt || peerAtt.mode !== attachment.mode) continue;

      let matches = false;
      if (attachment.mode === "session") {
        if (attachment.role === "mac") {
          matches = peerAtt.role === "ios" && peerAtt.clientPub === attachment.peerPub;
        } else {
          matches = peerAtt.role === "mac" && peerAtt.peerPub === attachment.clientPub;
        }
      } else {
        matches =
          peerAtt.role === (attachment.role === "mac" ? "ios" : "mac") &&
          peerAtt.pairAttemptId !== undefined &&
          peerAtt.pairAttemptId === attachment.pairAttemptId &&
          (peerAtt.pairExpiresAtMs ?? 0) > nowMs;
      }

      if (!matches) continue;
      try {
        peer.send(message);
      } catch {
        // Ignore broken peer sockets; close lifecycle handles cleanup.
      }
    }
  }

  private retirePairedClientsIfMacClosed(ws: RelayWebSocketLike): void {
    const att = ws.deserializeAttachment();
    if (!att || att.mode !== "pair" || att.role !== "mac" || !att.pairAttemptId) {
      return;
    }
    for (const peer of this.ctx.getWebSockets("mode:pair")) {
      if (peer === ws) continue;
      const peerAtt = peer.deserializeAttachment();
      if (peerAtt && peerAtt.role === "ios" && peerAtt.pairAttemptId === att.pairAttemptId) {
        try {
          peer.close(4004, "Mac pairing listener closed");
        } catch {
          // Ignore already-closed sockets
        }
      }
    }
  }

  private async deletePairAlarmIfNoPairSockets(closingWs: RelayWebSocketLike): Promise<void> {
    if (!this.ctx.storage?.deleteAlarm) {
      return;
    }
    const remaining = this.ctx.getWebSockets("mode:pair").some((peer) => {
      if (peer === closingWs) return false;
      const att = peer.deserializeAttachment();
      return att?.mode === "pair";
    });
    if (!remaining) {
      await this.ctx.storage.deleteAlarm();
    }
  }

  async webSocketClose(ws: RelayWebSocketLike, code: number, reason: string): Promise<void> {
    this.retirePairedClientsIfMacClosed(ws);
    await this.deletePairAlarmIfNoPairSockets(ws);
    try {
      ws.close(code, reason);
    } catch {
      // Ignore double close
    }
  }

  async webSocketError(ws: RelayWebSocketLike): Promise<void> {
    this.retirePairedClientsIfMacClosed(ws);
    await this.deletePairAlarmIfNoPairSockets(ws);
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Ignore already closed
    }
  }
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
};
