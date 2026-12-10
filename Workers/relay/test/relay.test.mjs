import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { handleRequest, isTimestampWithinWindow, PorinRelayDO, signatureExclusiveDeadlineMs } from "../src/index.ts";

function toBase64Url(bytes) {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(str) {
  const norm = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (norm.length % 4)) % 4;
  return new Uint8Array(Buffer.from(norm + "=".repeat(pad), "base64"));
}

async function generateEd25519KeyPair() {
  const pair = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await webcrypto.subtle.exportKey("raw", pair.publicKey));
  return { pair, rawPub, pubB64Url: toBase64Url(rawPub) };
}

async function signWsToken({ role, macPub, clientPub, mode = "session", peerPub = "", nonce = "nonce0123456789abcdef0123456789ab", ts, privateKey }) {
  const msg = new TextEncoder().encode(`porin-ws-v1\n${role}\n${macPub}\n${clientPub}\n${mode}\n${peerPub}\n${nonce}\n${ts}`);
  const sig = new Uint8Array(await webcrypto.subtle.sign("Ed25519", privateKey, msg));
  return toBase64Url(sig);
}

test("AASA endpoint returns /r/* Universal Link config", async () => {
  const req = new Request("https://porin.gigaptera.com/.well-known/apple-app-site-association");
  const res = await handleRequest(req, {
    PORIN_RELAY: { idFromName: () => ({ toString: () => "x" }), get: () => ({ fetch: async () => new Response() }) },
    APPLE_TEAM_ID: "TEAM123456",
    BUNDLE_ID: "com.gigaptera.porin",
  });

  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Content-Type"), "application/json");
  const json = await res.json();
  assert.deepEqual(json.applinks.details[0].appIDs, ["TEAM123456.com.gigaptera.porin"]);
  assert.equal(json.applinks.details[0].components[0]["/"], "/r/*");
});

test("/r/ fallback HTML validates params and sets strict zero-knowledge headers", async () => {
  const env = {
    PORIN_RELAY: { idFromName: () => ({ toString: () => "x" }), get: () => ({ fetch: async () => new Response() }) },
  };

  const ok = await handleRequest(new Request("https://porin.gigaptera.com/r/523c7996/req_01J"), env);
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("Referrer-Policy"), "no-referrer");
  assert.equal(ok.headers.get("Cache-Control"), "no-store");
  const html = await ok.text();
  assert.match(html, /href="porin:\/\/r\/523c7996\/req_01J"/);
  assert.doesNotMatch(html, /location\.href/);

  const xss = await handleRequest(
    new Request("https://porin.gigaptera.com/r/%3Cscript%3E/req_01J"),
    env
  );
  assert.equal(xss.status, 400);

  const traversal = await handleRequest(
    new Request("https://porin.gigaptera.com/r/abc/..%2Fetc"),
    env
  );
  assert.equal(traversal.status, 400);
});

test("/v1/ws edge pre-auth enforces fail-closed ALLOWED_MAC_IDS, mode/peerPub, nonce, timestamp, and Ed25519 signature", async () => {
  const mac = await generateEd25519KeyPair();
  const ios = await generateEd25519KeyPair();
  const nowMs = 1_796_880_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const nonce = "nonce0123456789abcdef0123456789ab";

  let doCalls = [];
  const fakeNamespace = {
    idFromName: (name) => ({ toString: () => name }),
    get: (id, opts) => ({
      fetch: async () => {
        doCalls.push({ id: id.toString(), opts });
        return new Response("upgraded", { status: 200 });
      },
    }),
  };

  const sig = await signWsToken({
    role: "ios",
    macPub: mac.pubB64Url,
    clientPub: ios.pubB64Url,
    mode: "session",
    peerPub: mac.pubB64Url,
    nonce,
    ts: nowSec,
    privateKey: ios.pair.privateKey,
  });

  const makeUrl = (overrides = {}) => {
    const params = new URLSearchParams({
      role: "ios",
      macPub: mac.pubB64Url,
      clientPub: ios.pubB64Url,
      mode: "session",
      peerPub: mac.pubB64Url,
      nonce,
      ts: String(nowSec),
      sig,
      ...overrides,
    });
    return `https://porin.gigaptera.com/v1/ws?${params.toString()}`;
  };

  // 1. Empty ALLOWED_MAC_IDS -> 403 fail-closed
  const rEmpty = await handleRequest(new Request(makeUrl()), { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: "" }, nowMs);
  assert.equal(rEmpty.status, 403);
  assert.equal(doCalls.length, 0);

  // 2. Unlisted Mac -> 403
  const otherMac = await generateEd25519KeyPair();
  const rOtherMac = await handleRequest(
    new Request(makeUrl()),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: otherMac.pubB64Url },
    nowMs
  );
  assert.equal(rOtherMac.status, 403);
  assert.equal(doCalls.length, 0);

  // 3. Expired timestamp (> 60s skew) -> 403
  const rExpired = await handleRequest(
    new Request(makeUrl({ ts: String(nowSec - 120) })),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: mac.pubB64Url },
    nowMs
  );
  assert.equal(rExpired.status, 403);

  // 4. Deterministic tampered signature -> 403 (flip decoded byte 0, never flaky on leading 'A')
  const sigBytes = fromBase64Url(sig);
  sigBytes[0] ^= 0xff;
  const badSig = toBase64Url(sigBytes);
  const rBadSig = await handleRequest(
    new Request(makeUrl({ sig: badSig })),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: mac.pubB64Url },
    nowMs
  );
  assert.equal(rBadSig.status, 403);

  // 5. Missing/invalid nonce or session peerPub -> 403
  const rBadNonce = await handleRequest(
    new Request(makeUrl({ nonce: "short" })),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: mac.pubB64Url },
    nowMs
  );
  assert.equal(rBadNonce.status, 403);

  const rMissingPeer = await handleRequest(
    new Request(makeUrl({ peerPub: "" })),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: mac.pubB64Url },
    nowMs
  );
  assert.equal(rMissingPeer.status, 403);

  // 6. Valid Ed25519 signature + allowlisted Mac -> invokes DO with locationHint: apac
  const rOk = await handleRequest(
    new Request(makeUrl()),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: mac.pubB64Url },
    nowMs
  );
  assert.equal(rOk.status, 200);
  assert.equal(doCalls.length, 1);
  assert.equal(doCalls[0].id, mac.pubB64Url);
  assert.deepEqual(doCalls[0].opts, { locationHint: "apac" });
});

test("/v1/ws edge verifies exact Swift-signed mode=pair URL fixture with pairAttempt binding", async () => {
  const swiftMacPub = "IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI";
  const swiftIosPub = "WJNmBKvaESvJSTNWnIL40MwN35Kj-DKfL0SPf0hKWUw";
  const swiftSig = "mEgW_2jN6Hw5Xxi1eDDBUJIHcnIARhyggWqJOWVhcmZEg1tnYwmYJAWc8ivkVDCqWXb53iYBQmjzwo0CjiVQAw";
  const fixtureNowMs = 1_796_880_000 * 1000;

  const doCalls = [];
  const fakeNamespace = {
    idFromName: (name) => ({ toString: () => name }),
    get: (id, opts) => ({
      fetch: async () => {
        doCalls.push({ id: id.toString(), opts });
        return new Response("upgraded", { status: 200 });
      },
    }),
  };

  const makeSwiftPairUrl = (overrides = {}) => {
    const params = new URLSearchParams({
      role: "ios",
      macPub: swiftMacPub,
      clientPub: swiftIosPub,
      mode: "pair",
      peerPub: swiftMacPub,
      nonce: "0123456789abcdef0123456789abcdef",
      ts: "1796880000",
      sig: swiftSig,
      pairAttempt: "swift-pair-fixture-1",
      ...overrides,
    });
    return `https://porin.gigaptera.com/v1/ws?${params.toString()}`;
  };

  const rOk = await handleRequest(
    new Request(makeSwiftPairUrl()),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: swiftMacPub },
    fixtureNowMs
  );
  assert.equal(rOk.status, 200);
  assert.equal(doCalls.length, 1);

  const rTamperedAttempt = await handleRequest(
    new Request(makeSwiftPairUrl({ pairAttempt: "swift-pair-fixture-2" })),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: swiftMacPub },
    fixtureNowMs
  );
  assert.equal(rTamperedAttempt.status, 403);

  const rMissingAttempt = await handleRequest(
    new Request(makeSwiftPairUrl({ pairAttempt: "" })),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: swiftMacPub },
    fixtureNowMs
  );
  assert.equal(rMissingAttempt.status, 403);

  const rSessionWithPairAttempt = await handleRequest(
    new Request(makeSwiftPairUrl({ mode: "session" })),
    { PORIN_RELAY: fakeNamespace, ALLOWED_MAC_IDS: swiftMacPub },
    fixtureNowMs
  );
  assert.equal(rSessionWithPairAttempt.status, 403);
});

test("PorinRelayDO isolates paired session routing, isolates pair mode, and rejects replayed nonces across evictions", async () => {
  class MockSocket {
    constructor() {
      this.attachment = null;
      this.sent = [];
      this.closed = false;
    }
    send(data) {
      this.sent.push(data);
    }
    close() {
      this.closed = true;
    }
    serializeAttachment(att) {
      this.attachment = structuredClone(att);
    }
    deserializeAttachment() {
      return this.attachment;
    }
  }

  let nextServerSocket = null;
  globalThis.WebSocketPair = class {
    constructor() {
      this[0] = new MockSocket();
      this[1] = new MockSocket();
      nextServerSocket = this[1];
    }
  };

  try {
    const persistedSockets = new Map();
    const doStorageMap = new Map([["nonce:expired_0000000000", 1]]);
    const sharedCtx = {
      storage: {
        async get(key) {
          return doStorageMap.get(key);
        },
        async put(key, val) {
          doStorageMap.set(key, val);
        },
        async delete(keyOrKeys) {
          if (Array.isArray(keyOrKeys)) {
            let count = 0;
            for (const k of keyOrKeys) {
              if (doStorageMap.delete(k)) count += 1;
            }
            return count;
          }
          return doStorageMap.delete(keyOrKeys);
        },
        async list(opts = {}) {
          const out = new Map();
          const prefix = opts.prefix ?? "";
          const limit = opts.limit ?? Infinity;
          for (const [k, v] of doStorageMap.entries()) {
            if (k.startsWith(prefix)) {
              out.set(k, v);
              if (out.size >= limit) break;
            }
          }
          return out;
        },
      },
      acceptWebSocket(ws, tags = []) {
        persistedSockets.set(ws, tags);
      },
      getWebSockets(tag) {
        const list = [];
        for (const [ws, tags] of persistedSockets.entries()) {
          if (!ws.closed && (!tag || tags.includes(tag))) {
            list.push(ws);
          }
        }
        return list;
      },
    };

    const upgradeFactory = (client) => ({ status: 101, webSocket: client });
    const nowSec = Math.floor(Date.now() / 1000);

    // Instance #1 accepts Mac <-> Phone A session, plus an unrelated Phone B in session mode, and Phone C in pair mode
    const do1 = new PorinRelayDO(sharedCtx, {}, upgradeFactory);
    const macSessionRes = await do1.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=mac&mode=session&clientPub=macPub123&peerPub=iosPubA&nonce=nonce_mac_session_0001&ts=${nowSec}`)
    );
    assert.equal(macSessionRes.status, 101);
    assert.equal(doStorageMap.has("nonce:expired_0000000000"), false);
    const macServerWs = nextServerSocket;

    await do1.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=session&clientPub=iosPubA&peerPub=macPub123&nonce=nonce_ios_session_0001&ts=${nowSec}`)
    );
    const iosAServerWs = nextServerSocket;

    await do1.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=session&clientPub=iosPubB&peerPub=macPub123&nonce=nonce_ios_session_0002&ts=${nowSec}`)
    );
    const iosBServerWs = nextServerSocket;

    await do1.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=mac&mode=pair&clientPub=macPub123&nonce=nonce_mac_pair_0001&ts=${nowSec}&pairAttempt=iso_attempt_1`)
    );

    await do1.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=pair&clientPub=iosPubC&peerPub=macPub123&nonce=nonce_ios_pair_0001&ts=${nowSec}&pairAttempt=iso_attempt_1`)
    );
    const iosCPairWs = nextServerSocket;

    // 1. Replay of already-used nonce across fresh DO instance MUST be rejected with 403
    const doReplay = new PorinRelayDO(sharedCtx, {}, upgradeFactory);
    const replayRes = await doReplay.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=session&clientPub=iosPubA&peerPub=macPub123&nonce=nonce_ios_session_0001&ts=${nowSec}`)
    );
    assert.equal(replayRes.status, 403);
    assert.equal(iosAServerWs.closed, false);

    // 2. Hibernation eviction: Mac -> Phone A delivers ONLY to Phone A, NEVER to Phone B or Pair-mode Phone C
    const do2 = new PorinRelayDO(sharedCtx, {}, upgradeFactory);
    const opaqueCiphertext = new Uint8Array([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);
    await do2.webSocketMessage(macServerWs, opaqueCiphertext);

    assert.equal(iosAServerWs.sent.length, 1);
    assert.deepEqual(iosAServerWs.sent[0], opaqueCiphertext);
    assert.equal(iosBServerWs.sent.length, 0);
    assert.equal(iosCPairWs.sent.length, 0);

    // 3. Unpaired Phone B cannot inject frames into Mac session
    const do3 = new PorinRelayDO(sharedCtx, {}, upgradeFactory);
    const roguePayload = new Uint8Array([0xBA, 0xAD]);
    await do3.webSocketMessage(iosBServerWs, roguePayload);
    assert.equal(macServerWs.sent.length, 0);

    // 4. Reverse direction Phone A -> Mac succeeds
    const replyCiphertext = new Uint8Array([0xCA, 0xFE, 0xBA, 0xBE]);
    await do3.webSocketMessage(iosAServerWs, replyCiphertext);
    assert.equal(macServerWs.sent.length, 1);
    assert.deepEqual(macServerWs.sent[0], replyCiphertext);
  } finally {
    delete globalThis.WebSocketPair;
  }
});

test("PorinRelayDO prunes >128 expired durable nonces across pages and enforces 256 active cap without evicting unexpired nonces", async () => {
  class MockSocket {
    constructor() {
      this.attachment = null;
      this.sent = [];
      this.closed = false;
    }
    send(data) { this.sent.push(data); }
    close() { this.closed = true; }
    serializeAttachment(att) { this.attachment = structuredClone(att); }
    deserializeAttachment() { return this.attachment; }
  }
  globalThis.WebSocketPair = class {
    constructor() {
      this[0] = new MockSocket();
      this[1] = new MockSocket();
    }
  };
  try {
    const persistedSockets = new Map();
    const doStorageMap = new Map();
    // Seed 300 expired durable nonces (>128 delete batch limit AND >256 list page limit)
    for (let i = 0; i < 300; i++) {
      doStorageMap.set(`nonce:expired_${String(i).padStart(4, "0")}`, 1);
    }
    const sharedCtx = {
      storage: {
        async get(key) { return doStorageMap.get(key); },
        async put(key, val) { doStorageMap.set(key, val); },
        async delete(keyOrKeys) {
          if (Array.isArray(keyOrKeys)) {
            if (keyOrKeys.length > 128) {
              throw new Error(`Exceeded Cloudflare 128-key storage.delete limit (${keyOrKeys.length})`);
            }
            let count = 0;
            for (const k of keyOrKeys) if (doStorageMap.delete(k)) count += 1;
            return count;
          }
          return doStorageMap.delete(keyOrKeys);
        },
        async list(opts = {}) {
          const out = new Map();
          const prefix = opts.prefix ?? "";
          const limit = opts.limit ?? Infinity;
          const startAfter = opts.startAfter;
          const sorted = Array.from(doStorageMap.entries())
            .filter(([k]) => k.startsWith(prefix) && (startAfter === undefined || k > startAfter))
            .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
          for (const [k, v] of sorted) {
            out.set(k, v);
            if (out.size >= limit) break;
          }
          return out;
        },
      },
      acceptWebSocket(ws, tags = []) { persistedSockets.set(ws, tags); },
      getWebSockets(tag) {
        const list = [];
        for (const [ws, tags] of persistedSockets.entries()) {
          if (!ws.closed && (!tag || tags.includes(tag))) list.push(ws);
        }
        return list;
      },
    };
    const upgradeFactory = (client) => ({ status: 101, webSocket: client });
    const nowSec = Math.floor(Date.now() / 1000);
    const relayDO = new PorinRelayDO(sharedCtx, {}, upgradeFactory);

    for (let i = 0; i < 256; i++) {
      const nonce = `nonce_cap_0000000000_${String(i).padStart(4, "0")}`;
      const res = await relayDO.fetch(
        new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=session&clientPub=iosA&peerPub=macPub&nonce=${nonce}&ts=${nowSec}`)
      );
      assert.equal(res.status, 101);
    }

    assert.equal(doStorageMap.has("nonce:expired_0000"), false);
    assert.equal(doStorageMap.has("nonce:expired_0299"), false);
    assert.equal(doStorageMap.size, 256);

    // 257th active nonce is rate-limited (429) WITHOUT evicting any unexpired nonce
    const overRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=session&clientPub=iosA&peerPub=macPub&nonce=nonce_cap_0000000000_0256&ts=${nowSec}`)
    );
    assert.equal(overRes.status, 429);
    assert.equal(doStorageMap.has("nonce:nonce_cap_0000000000_0000"), true);

    // Oldest unexpired nonce MUST still reject replay with 403
    const replayFirstRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=session&clientPub=iosA&peerPub=macPub&nonce=nonce_cap_0000000000_0000&ts=${nowSec}`)
    );
    assert.equal(replayFirstRes.status, 403);
  } finally {
    delete globalThis.WebSocketPair;
  }
});

test("PorinRelayDO aligns nonce retention through the exact exclusive edge signature deadline", async () => {
  class MockSocket {
    constructor() {
      this.attachment = null;
      this.closed = false;
    }
    send() {}
    close() { this.closed = true; }
    serializeAttachment(att) { this.attachment = structuredClone(att); }
    deserializeAttachment() { return this.attachment; }
  }
  globalThis.WebSocketPair = class {
    constructor() {
      this[0] = new MockSocket();
      this[1] = new MockSocket();
    }
  };
  try {
    const t0 = 1_000_000_000_250; // fractional second (.250s)
    const nowSecAtT0 = Math.floor(t0 / 1000);
    const tsSec = nowSecAtT0 + 60; // forward clock skew of +60s
    let currentNowMs = t0;

    const doStorageMap = new Map();
    const persisted = new Map();
    const sharedCtx = {
      storage: {
        async get(key) { return doStorageMap.get(key); },
        async put(key, val) { doStorageMap.set(key, val); },
        async delete(keys) {
          if (Array.isArray(keys)) {
            let n = 0;
            for (const k of keys) if (doStorageMap.delete(k)) n += 1;
            return n;
          }
          return doStorageMap.delete(keys);
        },
        async list(opts = {}) {
          const out = new Map();
          const prefix = opts.prefix ?? "";
          const limit = opts.limit ?? Infinity;
          for (const [k, v] of doStorageMap.entries()) {
            if (k.startsWith(prefix)) {
              out.set(k, v);
              if (out.size >= limit) break;
            }
          }
          return out;
        },
      },
      acceptWebSocket(ws, tags = []) { persisted.set(ws, tags); },
      getWebSockets(tag) {
        const list = [];
        for (const [ws, tags] of persisted.entries()) {
          if (!ws.closed && (!tag || tags.includes(tag))) list.push(ws);
        }
        return list;
      },
    };

    const relayDO = new PorinRelayDO(sharedCtx, {}, (client) => ({ status: 101, webSocket: client }), () => currentNowMs);
    const nonce = "nonce_boundary_0123456789abcdef";
    const reqUrl = `https://porin.gigaptera.com/v1/ws?role=ios&mode=session&clientPub=iosA&peerPub=macPub&nonce=${nonce}&ts=${tsSec}`;

    // Admit at t0 -> 101
    const first = await relayDO.fetch(new Request(reqUrl));
    assert.equal(first.status, 101);

    // At 120,749 ms past t0 (past the old fixed 120,000 ms TTL!), edge signature is STILL within window and DO MUST replay-reject
    const boundary = signatureExclusiveDeadlineMs(tsSec);
    currentNowMs = boundary - 1;
    assert.equal(isTimestampWithinWindow(tsSec, currentNowMs), true);
    const replayAtBoundaryMinus1 = await relayDO.fetch(new Request(reqUrl));
    assert.equal(replayAtBoundaryMinus1.status, 403);

    // At exact exclusive deadline, edge rejects with out-of-window and a fresh valid tsSec prunes the expired nonce
    currentNowMs = boundary;
    assert.equal(isTimestampWithinWindow(tsSec, currentNowMs), false);
    const freshTsSec = Math.floor(currentNowMs / 1000);
    const nextRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=session&clientPub=iosA&peerPub=macPub&nonce=nonce_after_boundary_0123456&ts=${freshTsSec}`)
    );
    assert.equal(nextRes.status, 101);
    assert.equal(doStorageMap.has(`nonce:${nonce}`), false);
  } finally {
    delete globalThis.WebSocketPair;
  }
});

test("PorinRelayDO binds pair-mode slots to an expiring Mac pairing-attempt ID and retires stale phones", async () => {
  class MockSocket {
    constructor() {
      this.attachment = null;
      this.sent = [];
      this.closed = false;
      this.closeCode = null;
    }
    send(data) { this.sent.push(data); }
    close(code) { this.closed = true; this.closeCode = code ?? null; }
    serializeAttachment(att) { this.attachment = structuredClone(att); }
    deserializeAttachment() { return this.attachment; }
  }
  let nextServerSocket = null;
  globalThis.WebSocketPair = class {
    constructor() {
      this[0] = new MockSocket();
      this[1] = new MockSocket();
      nextServerSocket = this[1];
    }
  };
  try {
    let currentNowMs = 1_796_880_000_000;
    const persisted = new Map();
    const doStorageMap = new Map();
    let scheduledAlarmMs = null;
    const sharedCtx = {
      storage: {
        async get(key) { return doStorageMap.get(key); },
        async put(key, val) { doStorageMap.set(key, val); },
        async delete(key) { return doStorageMap.delete(key); },
        async list() { return new Map(); },
        async getAlarm() { return scheduledAlarmMs; },
        async setAlarm(scheduledTime) {
          scheduledAlarmMs = scheduledTime instanceof Date ? scheduledTime.getTime() : scheduledTime;
        },
        async deleteAlarm() { scheduledAlarmMs = null; },
      },
      acceptWebSocket(ws, tags = []) { persisted.set(ws, tags); },
      getWebSockets(tag) {
        const out = [];
        for (const [ws, tags] of persisted.entries()) {
          if (!ws.closed && (!tag || tags.includes(tag))) out.push(ws);
        }
        return out;
      },
    };
    const relayDO = new PorinRelayDO(sharedCtx, {}, (client) => ({ status: 101, webSocket: client }), () => currentNowMs);
    const nowSec = () => Math.floor(currentNowMs / 1000);

    // 1. Phone connecting with no active matching Mac attempt -> 409 WITHOUT consuming nonce
    const noMacRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=pair&clientPub=iosPubC&peerPub=macPairPub&nonce=nonce_pair_nomac_001&ts=${nowSec()}&pairAttempt=attempt_1`)
    );
    assert.equal(noMacRes.status, 409);
    assert.equal(doStorageMap.has("nonce:nonce_pair_nomac_001"), false);

    // 2. Mac listener opens attempt_1; wrong attempt_wrong rejected (no nonce consumed); Phone C admitted
    const macPairRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=mac&mode=pair&clientPub=macPairPub&nonce=nonce_pair_mac_00001&ts=${nowSec()}&pairAttempt=attempt_1`)
    );
    assert.equal(macPairRes.status, 101);
    const macWs = nextServerSocket;

    const wrongAttemptRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=pair&clientPub=iosPubC&peerPub=macPairPub&nonce=nonce_pair_wrong_001&ts=${nowSec()}&pairAttempt=attempt_wrong`)
    );
    assert.equal(wrongAttemptRes.status, 409);
    assert.equal(doStorageMap.has("nonce:nonce_pair_wrong_001"), false);

    const phoneCRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=pair&clientPub=iosPubC&peerPub=macPairPub&nonce=nonce_pair_c_000001&ts=${nowSec()}&pairAttempt=attempt_1`)
    );
    assert.equal(phoneCRes.status, 101);
    const phoneCWs = nextServerSocket;

    // 3. Concurrent Phone D on same attempt_1 -> 409 (and nonce NOT consumed)
    const phoneDRejectedRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=pair&clientPub=iosPubD&peerPub=macPairPub&nonce=nonce_pair_d_000001&ts=${nowSec()}&pairAttempt=attempt_1`)
    );
    assert.equal(phoneDRejectedRes.status, 409);
    assert.equal(doStorageMap.has("nonce:nonce_pair_d_000001"), false);

    // Mac <-> Phone C exchange continues undisturbed; same Phone C can reconnect cleanly on attempt_1
    const offer = new Uint8Array([0x01, 0x02, 0x03]);
    await relayDO.webSocketMessage(macWs, offer);
    assert.equal(phoneCWs.sent.length, 1);

    const phoneCReconnectRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=pair&clientPub=iosPubC&peerPub=macPairPub&nonce=nonce_pair_c_000002&ts=${nowSec()}&pairAttempt=attempt_1`)
    );
    assert.equal(phoneCReconnectRes.status, 101);
    assert.equal(phoneCWs.closed, true);
    const phoneC2Ws = nextServerSocket;

    // 4. Mac issues attempt_2 -> AUTOMATICALLY retires stale Phone C (without Phone C closing itself!) and admits Phone D
    const macAttempt2Res = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=mac&mode=pair&clientPub=macPairPub&nonce=nonce_pair_mac_00002&ts=${nowSec()}&pairAttempt=attempt_2`)
    );
    assert.equal(macAttempt2Res.status, 101);
    const macWs2 = nextServerSocket;
    assert.equal(phoneC2Ws.closed, true);
    assert.equal(macWs.closed, true);

    const phoneDAdmittedRes = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=pair&clientPub=iosPubD&peerPub=macPairPub&nonce=nonce_pair_d_000002&ts=${nowSec()}&pairAttempt=attempt_2`)
    );
    assert.equal(phoneDAdmittedRes.status, 101);
    const phoneDWs = nextServerSocket;

    // 5. Mac closing its pair listener automatically retires attached Phone D & deletes idle alarm
    await relayDO.webSocketClose(macWs2, 1000, "done");
    assert.equal(phoneDWs.closed, true);
    assert.equal(phoneDWs.closeCode, 4004);
    assert.equal(scheduledAlarmMs, null);

    // 6. Expiry automatically closes pair sockets and prevents stale messages or late join
    const macAttempt3Res = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=mac&mode=pair&clientPub=macPairPub&nonce=nonce_pair_mac_00003&ts=${nowSec()}&pairAttempt=attempt_3`)
    );
    assert.equal(macAttempt3Res.status, 101);
    const macWs3 = nextServerSocket;
    assert.equal(scheduledAlarmMs, currentNowMs + 300_000);
    const phoneC3Res = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=pair&clientPub=iosPubC&peerPub=macPairPub&nonce=nonce_pair_c_000003&ts=${nowSec()}&pairAttempt=attempt_3`)
    );
    assert.equal(phoneC3Res.status, 101);
    const phoneC3Ws = nextServerSocket;

    currentNowMs += 301_000; // Past 300s PAIR_ATTEMPT_TTL_MS
    await relayDO.webSocketMessage(macWs3, new Uint8Array([0x01]));
    assert.equal(macWs3.closeCode, 4005);
    assert.equal(phoneC3Ws.sent.length, 0);

    // 7. Scheduled DO alarm on a fresh reactivated DO closes idle pair sockets at 300s deadline with ZERO traffic
    const macAttempt4Res = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=mac&mode=pair&clientPub=macPairPub&nonce=nonce_pair_mac_00004&ts=${nowSec()}&pairAttempt=attempt_4`)
    );
    assert.equal(macAttempt4Res.status, 101);
    const macWs4 = nextServerSocket;
    assert.equal(scheduledAlarmMs, currentNowMs + 300_000);
    const phoneC4Res = await relayDO.fetch(
      new Request(`https://porin.gigaptera.com/v1/ws?role=ios&mode=pair&clientPub=iosPubC&peerPub=macPairPub&nonce=nonce_pair_c_000004&ts=${nowSec()}&pairAttempt=attempt_4`)
    );
    assert.equal(phoneC4Res.status, 101);
    const phoneC4Ws = nextServerSocket;

    currentNowMs += 300_000; // Exact 300s PAIR_ATTEMPT_TTL_MS deadline, zero traffic delivered
    const reactivatedDO = new PorinRelayDO(sharedCtx, {}, (client) => ({ status: 101, webSocket: client }), () => currentNowMs);
    await reactivatedDO.alarm();
    assert.equal(macWs4.closed, true);
    assert.equal(macWs4.closeCode, 4005);
    assert.equal(phoneC4Ws.closed, true);
    assert.equal(phoneC4Ws.closeCode, 4005);
    assert.equal(scheduledAlarmMs, null);
  } finally {
    delete globalThis.WebSocketPair;
  }
});
