# porin 詳細設計書 v2.0（二重監査反映・最終確定版）

> **位置づけ**: 日本の自宅ヘッドレス Mac mini（IPoE MAP-E / DS-Lite）と外出先 iPhone（4G/5G CGNAT・公衆 Wi-Fi）の間で、CLI ブラウザ認証・開発中 `localhost` プレビュー・LLM ハンドオフを、ハーネス（T3 / Claude Code / Codex / SSH 等）に一切依存せず、Apple 純正の SwiftUI × `SFSafariViewController` 体験＋ゼロ知識 E2E WebSocket リレーで完結させるための確定設計仕様書。
>
> **改訂履歴（v2.0）**: 独立した設計・セキュリティ監査を受け、トランスポートを **Option B（Cloudflare Worker + Durable Objects WebSocket Hibernation + 純正 `CryptoKit` E2EE）** へ一本化し、全 Critical / Warning / Nit 指摘を構造的に解消した最終確定版。

---

## 1. プロダクト概要・設計原則

### 背景と解決する課題

外出先からモバイル版 T3 やリモート端末越しに自宅 Mac mini 上の開発作業・CLI 操作を行う際、以下の 3 場面で PC 前へ戻る必要が生じるペインを解消する。

1. **CLI のブラウザ認証・課金・設定承認**: `gcloud` / `wrangler` / `aws` / `gh` / Stripe 等が Mac 上で `http://localhost:<port>/callback` 前提のブラウザを開き、外出先スマホから到達できない。
2. **Mac 上の `localhost` 確認**: 開発サーバー（Next.js / Vite / Go API / WebSocket HMR）を、外出先の iPhone から自然な操作感で確認・デバッグしたい。
3. **LLM エージェント主導の認証・人間操作依頼**: AI エージェント（T3 / Claude Code / Codex 等）が Device Code 認証や管理画面操作をチャットリンク（`porin link`）や通知（`porin open`）で iPhone へ渡し、完了と同時に自動再開したい。

### ターゲット環境 & プロジェクト名

- **前提デプロイ環境**: 自宅ヘッドレス Mac mini（常時稼働・初回 GUI ログイン済み・画面ロック可）↔ 外出先 iPhone（日本の 4G/5G CGNAT・新幹線／カフェ Wi-Fi・T3 モバイルアプリ）。
- **プロジェクト名（確定）**: `porin`（CLI: `porin` / URL Scheme: `porin://` / Bundle ID: `com.gigaptera.porin` / Relay: `porin.gigaptera.com`）。

### 4 つの確定設計原則

1. **ハーネス完全非依存（OS レベルフック）**
   - T3 アプリの改造やフォークを一切行わない。macOS デフォルトブラウザルーター（`/usr/bin/open` 捕捉）＋ `$BROWSER` シム ＋ `porin` CLI（および任意の stdio MCP）により、T3・将来の別ハーネス・Claude Code・Codex・SSH のすべてでそのまま動作する。
2. **100% Pure Apple SDK による純正 SwiftUI クラフト**
   - 外部 Rust FFI バイナリ（`IrohLib` 等）を完全に排除し、`CryptoKit` + `Network.framework` + `SwiftUI` のみで構成する。
   - macOS（`LSUIElement = true` メニューバー常駐）と iOS で SF Symbols、`.ultraThinMaterial`、Haptics（`sensoryFeedback`）、Dynamic Type、Dark Mode を徹底する（iOS 18+ / macOS 15+ を基準とし、iOS 26/27 系の Liquid Glass 修飾子は `#available` 境界で安全に分離する）。
3. **`SFSafariViewController` 一本化（正確な Apple 仕様準拠）**
   - 外部ブラウザ遷移や排他問題のあるローカル VPN 拡張（`NEPacketTunnelProvider`）はスコープ外とし、`SFSafariViewController` のみに統一する。
   - **Cookie 仕様の明確化**: iOS 11 以降、`SFSafariViewController` は Mobile Safari 本体とは Cookie を共有せず、**`porin` 専用の永続 Safari データストア**を持つ。そのため初回ログイン時は OS 共通 AutoFill（Chrome パスワード / 1Password / iCloud キーチェーン）・Face ID パスキーでログインし、**2 回目以降は `porin` 内にセッションが保持**される。
   - **重ね UI 禁止**: Apple ガイドラインおよび Out-of-Process 描画制約に従い、`SFSafariViewController` の上へカスタムトーストやピルを重ねない。事前確認・コードコピーは提示前、完了通知は自動 `dismiss` 後の親 SwiftUI 画面に配置する。
4. **ゼロ知識 E2E WebSocket リレー（Option B 一本化）**
   - Cloudflare Workers Paid（$5/月）と所有ドメイン（例：`gigaptera.com` 配下）上の **単一 Worker（`Workers/relay`）** に、① DO WebSocket Hibernation 暗号文リレー、② 静的 AASA（Universal Link `/r/*`）、③ APNs HTTP/2 中継（Phase 2）を統合する。
   - リレーは TLS を終端しても中身を見られないよう、**毎接続 Ephemeral `X25519` + ペア済み `Ed25519` 相互署名 + `ChaChaPoly`（厳密単調増加 `uint64` Nonce）** の端末間 E2E 暗号化を必須とする。

---

## 2. システム全体アーキテクチャ & 技術スタック

### 全体構成図

```mermaid
flowchart LR
    CLI["Mac CLI / DevServer / Harness"] -->|"1. open URL or CLI link"| MacApp["MacApp (MenuBar + Router)"]
    MacApp -->|"2a. Local mode"| DesktopBrowser["Desktop Browser (Chrome / Arc / Safari)"]
    MacApp -->|"2b. Push metadata only (Phase 2)"| RelayWorker["Cloudflare Worker (DO WS + AASA + APNs)"]
    RelayWorker -->|"3. Opaque APNs HTTP/2"| APNs["Apple APNs"]
    APNs -->|"4a. Verify Ed25519 + Decrypt (NSE)"| iOSApp["iOSApp (SwiftUI + SFSafariViewController)"]
    CLI -->|"2c. porin link (No Push)"| Chat["Chat / T3 / Slack"]
    Chat -->|"4b. 1-tap Universal Link (onOpenURL)"| iOSApp
    MacApp <-->|"5. WSS TCP 443 + CryptoKit E2EE (32KiB Mux)"| RelayWorker
    RelayWorker <-->|"5b. Encrypted Ciphertext Pipe"| iOSApp
    iOSApp -->|"6. BoundOrigin 127.0.0.1 / ::1"| SafariVC["SFSafariViewController"]
```

### Option B（Cloudflare DO E2EE WS）採用理由と設計上の前提

二重監査の比較を踏まえ、初期案の `IrohLib v1.2.0`（Option A）を廃止して **Option B（Cloudflare DO WebSocket Hibernation + 純正 `CryptoKit` E2EE）** を採用する。

- **日本の自宅回線 × 外出先 5G への適合性**: 日本の住宅光回線（MAP-E / DS-Lite）と携帯キャリア 4G/5G CGNAT、さらに UDP 443 を遮断する新幹線・カフェ Wi-Fi でも、外向き TCP 443（`wss://`）は STUN 待ちゼロで即開通する。`IrohLib` の `presetN0()` が使う公開リレー（アジアはシンガポール拠点・帯域制限あり）を回避し、別途東京に `iroh-relay` 用 VPS を維持する必要もない。
- **インフラ一本化 & 課金試算（Cloudflare Workers Paid $5/月）**: Workers Paid には月 100 万 DO リクエストと 400,000 GB-s が含まれ、WebSocket 受信メッセージには **20:1 の課金割引比率**が適用される（送信およびオートレスポンス Ping は非課金、Hibernation 待機中は 0 GB-s）。例えば月 10 GiB を `32 KiB` フレームで流しても受信換算約 1.6 万リクエスト（枠の 2% 未満）に収まる。
- **配置に関する現実的な注記**: Cloudflare のエッジ（PoP）が東京（NRT）でも Durable Object 本体の配置は別途 `locationHint: "apac"` 指定が目安となり実配置は自動決定されるため、Phase 1 実機テストで実測 p50/p95 を記録して評価する。将来同一 LAN 内でのさらなる低遅延が欲しくなった場合に備え、通信層は `TransportChannel` プロトコルで抽象化し、任意で Bonjour 直接通信を後から差し込める構造とする。

### 検証済みローカル環境 & 技術スタック一覧

| レイヤー | 採用技術・構成 | 備考・監査反映点 |
| :--- | :--- | :--- |
| 開発環境（検証済） | macOS 27.0.1 (`arm64`), Xcode 27.0 (`27A5218g`), Swift 6.4 | SDK: `iphoneos27.0`, `iphonesimulator27.0`, `macosx27.0` |
| ビルド補助（検証済） | `xcodegen` 2.44.1, `node` v23.11.0, `pnpm` 10.28.2 | Rust / C FFI ツールチェイン完全不要 |
| 暗号コア（分離ターゲット） | `PorinCrypto` (Pure `CryptoKit` + `Foundation`) | 24MB 制限の `NSE` へ通信層を引き込まないため独立分離 |
| 共有コアパッケージ | `SharedKit` (Swift 6 Strict Concurrency) | E2EE セッション・`32KiB` 多重化・クレジット流量制御・`DualStackLoopbackProxy` |
| macOS アプリ | `MacApp` (SwiftUI `MenuBarExtra`, `LSUIElement = true`) | **非 App Sandbox + Hardened Runtime**・既定ブラウザルーター・`libproc` |
| iOS アプリ | `iOSApp` (SwiftUI + `SFSafariViewController` + `AVFoundation`) | 事前確認カード・自動 `dismiss`・2FA バックグラウンド復帰・QR/ペーストペアリング |
| iOS 通知拡張（Phase 2） | `iOSAppNotificationService` (`UNNotificationServiceExtension`) | `PorinCrypto` のみリンク、App Group Keychain、ピン留め Mac 署名検証 |
| 統合中継エッジ | `Workers/relay` (Cloudflare Workers + Durable Objects TS) | DO WS Hibernation（エッジ事前認証）＋ 静的 AASA `/r/*` ＋ APNs HTTP/2（Phase 2） |
| Phase 3 Linux 対応 | 任意の標準 WSS + E2EE CLI エージェント | 同一バイナリプロトコル準拠（Rust/Go/Python いずれでも実装可） |

---

## 3. 画面レイアウト & Apple 純正 UX 設計

全ワイヤーフレームはモバイル幅（横 38 桁）で崩れないよう統一し、Apple HIG に反する「`SFSafariViewController` 上への重ね UI」を排除した構成とする。

### 3-1. iOS ホーム画面（ランチャー & 接続ハブ）

```text
+------------------------------------+
| porin                          (+) |
|  (*) My-Mac-mini · Connected       |
+------------------------------------+
|  [  Auto  |   Phone   |   Mac  ]   |
+------------------------------------+
| PENDING & RECENT                   |
| +--------------------------------+ |
| | > Google Cloud Auth       now  | |
| |   accounts.google.com  :8085   | |
| +--------------------------------+ |
| |   Cloudflare Wrangler     12m  | |
| |   dash.cloudflare.com  :8976   | |
| +--------------------------------+ |
|                                    |
| ACTIVE LOCALHOST (DISPLAY)         |
| +--------------------------------+ |
| | [N] :3000  next-server     >   | |
| | [V] :5173  vite (web)      >   | |
| | [G] :8080  go-api          >   | |
| +--------------------------------+ |
|  Diagnostics & Tunnel Metrics  >   |
+------------------------------------+
```

- **Status Pill**: 再接続中に古い接続種別や古い RTT が残らないよう、接続状態（`Connected` / `Reconnecting...` / `Standby`）のみを簡潔に表示し、詳細 RTT や経路情報は `Diagnostics & Tunnel Metrics` 画面へ分離する。
- **Active Localhost (Display)**: `libproc` で取得したポート一覧は「表示専用」であり、タップして明示したプレビュー（と許可済みコンパニオン）にのみ `ForwardGrant` を発行する。

### 3-2. 事前確認 → `SFSafariViewController` → 完了シート（Apple 規約準拠フロー）

```text
+------------------------------------+
| 認証リクエストの確認    github.com |
+------------------------------------+
| 接続先: My-Mac-mini (署名検証済)   |
| 要求元: CLI (gh auth login)        |
| 開始ホスト: github.com             |
| コード: ABCD-1234 (ローカルコピー) |
|                                    |
|  [ キャンセル ]   [ ブラウザ開く ] |
+------------------------------------+
          |
          v
+------------------------------------+
| Done  [A] github.com/login...   @  |
+------------------------------------+
|   SFSafariViewController (素のUI)  |
|   (重畳UIゼロ / 再コピーは共有内)  |
+------------------------------------+
          | (Callback自動close / Done)
          v
+------------------------------------+
| +--------------------------------+ |
| | (v) 認証完了 - Macへ送信済     | |
| +--------------------------------+ |
| 操作完了の確認          github.com |
| トークン返送 (CLI依頼・マスク):    |
| [ *******************            ] |
|  [ キャンセル ]   [ 完了して続行 ] |
+------------------------------------+
```

1. **提示前確認カード（機密操作 / `--code` / `--secret-prompt` 時）**: `SFSafariViewController` を開く前に SwiftUI シートで、ペア済み Mac 名、要求元（`CLI` / `MCP` / `BrowserRouter`）、開始ホスト（等幅太字＋IDN Punycode 警告）、認証コード（確認後に `.localOnly: true` かつ 300 秒有効期限付きで `UIPasteboard` へ 1 度だけコピー）を明示する。
2. **`SFSafariViewController` 表示中**: 重ね UI は一切置かない。表示中にコード再コピーが必要になった場合のみ、標準共有シート（`UIActivity`）で再コピーを提供する。
3. **終了後（自動 `dismiss` / `Done` 後）**: Mac から認証コールバック到達（`CallbackObserved`）を受信した時は 0.5 秒後にシートを自動 `dismiss` し、親画面で `.success` ハプティクス＋すりガラストーストを表示する。`requiresAck` 時は親画面に操作完了確認シートを表示する。

### 3-3. iOS ペアリング画面（QR カメラ ＋ チケットペースト併用）

```text
+------------------------------------+
| Cancel          Pair a Mac         |
+------------------------------------+
|       +--------------------+       |
|       |   Camera Preview   |       |
|       |   (Scan Mac QR)    |       |
|       +--------------------+       |
|  `porin pair` チケットでも可:      |
|  [ ペアリングチケットをペースト ]  |
+------------------------------------+
          | (検証成功後)
          v
+------------------------------------+
|           (v) Connected            |
|            My-Mac-mini             |
|      Ed25519 Verified · E2E        |
|           [  Done  ]               |
+------------------------------------+
```

- 自宅にヘッドレス Mac mini があり、外出先または手元の **iPhone 1 台だけ（SSH 経由）** でペアリングする場合、自分の iPhone 画面に表示された QR を自分のカメラで撮ることは物理的に不可能である。そのため `porin pair` が生成するチケット文字列（`macIdentityPub` ピン留め込み）をコピーし、`[ ペアリングチケットをペースト ]` で登録できる導線を必須とする。

### 3-4. iOS ロック画面・Push 通知フロー（Phase 2・メタデータのみ）

```text
+------------------------------------+
|  [porin]                      now  |
|  認証リクエスト - My-Mac-mini      |
|  `gcloud` がログイン認証を要求     |
|  accounts.google.com (:8085)       |
+------------------------------------+
     | 1タップ -> pendingHandoff
     v
  WS再接続後に GetRequest(reqId) 取得
  -> 事前確認 -> SFSafariVC 起動
```

### 3-5. macOS メニューバーポップオーバー（`MenuBarExtra`）

```text
+------------------------------------+
| porin               (*) Connected  |
| iPhone 16 Pro · Relay (Ready)      |
+------------------------------------+
| Routing  [ Auto | Phone | Mac ]    |
| Status: Headless (Force Phone)     |
+------------------------------------+
| Active Localhost (3)               |
|  :3000  next-server      [Send ->] |
|  :5173  vite             [Send ->] |
|  :8080  go-api           [Send ->] |
+------------------------------------+
| [ Send Clipboard URL to iPhone ]   |
+------------------------------------+
| Diagnostics...   Settings...  Quit |
+------------------------------------+
```

### 3-6. macOS ネイティブ `Settings` ウィンドウ

```text
+------------------------------------+
|  [General]   [Routing]   [Devices] |
+------------------------------------+
|  Mac Browser (Local mode):         |
|   [ Google Chrome            v ]   |
|  [x] デフォルトブラウザとして登録  |
|                                    |
|  Headless Auto Safety:             |
|  [x] 画面ロック/Display 0はPhone   |
|   Idle Threshold: [ 90 sec  -o-- ] |
|                                    |
|  Paired Devices:                   |
|   iPhone 16 Pro  [Revoke]  [+ QR]  |
+------------------------------------+
```

### 3-7. Apple 純正仕上げガイドライン

- **Haptics (`sensoryFeedback`)**: モード切替（`.selection`）、ペアリング・認証確認成功（`.success`）、接続／ポート確保失敗（`.error`）。
- **Typography & Materials**: 等幅 `SF Mono`（ホスト名・ポート・`reqId`）＋ `.ultraThinMaterial` ＋ `InsetGroupedListStyle` ＋ Dynamic Type / Dark Mode 自動追従。
- **OS 下限境界**: `SharedKit` / `iOSApp` / `MacApp` の機能要件（`iOS 18+ / macOS 15+`）と iOS 26+ 専用 Liquid Glass API は `#available` 境界で分離し、ビルド分岐破綻を防ぐ。Dynamic Island Live Activity は常時不要のため MVP から削除。

---

## 4. 通信プロトコル・暗号化多重化 & Loopback ポート転送設計

Option B の落とし穴をすべて塞ぐため、**暗号ハンドシェイク・チャンク多重化・クレジット流量制御・DO Hibernation・`ForwardGrant`・2FA サスペンド復帰** を厳密に定義する。

### 4-1. 端末間 E2E セッションハンドシェイク（Option B ガードレール①）

リレー（Cloudflare DO）は接続中の全バイト列を中継するが、アプリ層では以下を強制する：

1. **長期鍵は署名用途のみ**: ペアリング時に交換・ピン留めするのは `Curve25519.Signing.PublicKey`（`Ed25519`）のみとする。長期静的 `X25519` 鍵による直接暗号化は、再接続時の同一 Nonce 再利用および前方秘匿性欠如を招くため**禁止**する。
2. **毎接続 Ephemeral ECDH + Transcript 署名**:
   - WebSocket 再接続のたびに、Mac と iPhone の双方が **使い捨ての Ephemeral `X25519` 鍵ペア** と `sessionId`（128-bit 乱数）を生成し、`ClientHello` / `ServerHello` を交換する。
   - 双方がトランスクリプト全体 `("porin-e2e-v1" || macEdPub || iosEdPub || macEphPub || iosEphPub || sessionId)` に対する **`Ed25519` 署名**を付与し、相手のピン留め済み `Ed25519` 公開鍵で検証する（SIGMA 型相互認証）。
3. **方向別鍵導出 & 厳密単調増加 Nonce**:
   - `HKDF-SHA256`（salt: `sessionId`, info: `"mac->ios"` / `"ios->mac"`）から方向別の対称鍵 `k_mac_to_ios` と `k_ios_to_mac` を導出する。
   - 送信レコードは **`[ 8 bytes: seq (uint64 BE) ] [ ciphertext + 16B ChaChaPoly tag ]`** とし、12 バイト Nonce は `[4B zero || 8B seq]` で生成、受信側は `seq > lastSeenSeq` を厳密検証する（巻き戻し・重複・オーバーフロー時は即切断して再ハンドシェイク）。

### 4-2. 単一バイナリ多重化フレーム & クレジット流量制御（Option B ガードレール②）

暗号化されたレコード平文は、旧設計の 3B/4B 表記揺れを廃し、単一のバイナリ多重化フレームに統一する：

```text
[ 1B frameType ] [ 4B streamId (u32 BE) ] [ 2B payloadLen (u16 BE) ] [ payload ]
```

| `frameType` | `streamId` | `payload` 内容 | 用途 |
| :--- | :--- | :--- | :--- |
| `0x01` `CONTROL` | `0` 固定 | 4B 長さ不要の単一 JSON（最大 64 KiB） | 制御メッセージ送受信 |
| `0x02` `STREAM_OPEN` | `1...`（奇数: iOS発） | `grantId (16B UUID) + targetPort (u16 BE)` | `ForwardGrant` 付きストリーム開設 |
| `0x03` `STREAM_DATA` | `>= 1` | 生 TCP バイト列（**最大 `32 KiB`**） | 透過バイト転送 |
| `0x04` `WINDOW_UPDATE` | `>= 1` | `creditDelta (u32 BE)` | ストリーム受信クレジット補充 |
| `0x05` `STREAM_FIN` | `>= 1` | 空（0B） | 片方向 TCP ハーフクローズ |
| `0x06` `STREAM_RST` | `>= 1` | `errorCode (u16 BE)` | 異常終了・拒否・即座破棄 |

- **HoL ブロッキング & DO 128MB OOM 回避**:
  1. `STREAM_DATA` は最大 **`32 KiB`** チャンクへ分割し、送信スケジューラは **`streamId == 0`（`CONTROL`）を最優先** したうえで各アクティブストリームをラウンドロビン送信する。
  2. 各ストリームに初期受信ウィンドウ **`256 KiB`** を設定し、対向側のローカル TCP ソケットへ `write` 完了した分だけ `WINDOW_UPDATE` を返す。ウィンドウ残量が 0 になった場合はローカル TCP の `read` を停止して端から端へのバックプレッシャーを効かせる。
  3. 1 接続あたりの同時アクティブストリーム上限（既定 64）と総送信キュー上限（`8 MiB`）を設け、Cloudflare Worker Isolate（128 MB）や WS フレーム上限（32 MiB）でのメモリ枯渇を構造的に防ぐ。

### 4-3. Cloudflare DO WebSocket Hibernation 設計（Option B ガードレール③・④）

- **エッジ事前認証（課金枯渇防止）**: DO のルーティングキーは推測不能な 256-bit `macIdentityPub`（base64url）とするが、さらに手前の **ステートレス Worker 入口で `ALLOWED_MAC_IDS`（必須）とクライアントの `Ed25519` 署名付き短命接続トークン（`mac` またはペア済み `ios`）を検証** し、不正な接続は DO を一切起動せず `403` で遮断する。
- **ステートレス Hibernation 復元**: DO WebSocket Hibernation は無通信 10 秒で JS インスタンスを破棄するため、JS のメモリ変数にピア状態を保持しない。接続受理時は `this.ctx.acceptWebSocket(ws, ["role:mac"])` / `["role:ios:<deviceId>"]` と `ws.serializeAttachment({ role, deviceId, sessionNonce })` に非秘密ルーティング情報のみを保存し、`webSocketMessage` 復帰時は `this.ctx.getWebSockets(...)` とアタッチメントから送信先 WebSocket を復元する（不整合時は旧ソケットを閉じて端末側へ再ハンドシェイクを促す）。
- **Keepalive**: `this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"))` を用いて、DO を起こさずに NAT タイムアウトを防ぐ。

### 4-4. Control メッセージ一覧 & 完了根拠の型分離

| `type` | 方向 | 主なフィールド | 用途 |
| :--- | :--- | :--- | :--- |
| `PairRequest` | iPhone → Mac | `pairingSecret`, `deviceName`, `pushPubKeyX25519?`, `apnsToken?` | ペアリング専用セッションでの招待消費 |
| `PairAck` | Mac → iPhone | `accepted`, `macName`, `reason?` | ペアリング確定 |
| `Hello` | 双方向 | `protocolVersion`, `deviceName`, `capabilities` | E2EE 確立後のアプリ層能力交換 |
| `SetRoutingMode` | 双方向 | `mode` (`"auto" \| "phone" \| "mac"`) | 振り分けモード同期 |
| `OpenUrl` | Mac → iPhone | `requestId`（必須）, `grant?`, `url`, `sourceApp?`, `title?`, `note?`, `copyCode?`, `requiresAck?`, `secretPrompt?`, `expiresAt` | 認証 URL・開発プレビュー・LLM 依頼送信 |
| `GetRequest` | iPhone → Mac | `requestId` | Universal Link / Push タップ後の詳細取得 |
| `RequestDetails` | Mac → iPhone | `requestId`, `status` (`"ok" \| "expired" \| "unknown"`), `openUrl?` | `GetRequest` 応答 |
| `PortList` | Mac → iPhone | `ports`, `observationScope`, `skippedCount` | 表示専用の `Active Localhost` 一覧 |
| `CallbackObserved` | Mac → iPhone | `requestId`（必須）, `port`, `matchedPath`, `hasOAuthError` | OAuth リダイレクト観測通知（UI 自動閉じ用） |
| `ActionCompleted` | iPhone → Mac | `requestId`（必須）, `status` (`"completed" \| "cancelled"`), `secretPayload?` | ユーザー確認完了・キャンセル・秘密返送 |

#### 完了根拠の型分離（`HandoffOutcome`）と単一終端状態機械

- **非破壊 HTTP 先頭行タップ（Non-Mutating Tap）**: ワイヤ上の生 TCP バイトは 1 バイトも書き換えないまま、`ForwardGrant` が `oauthCallback(expectedPath:)` に紐づくポートのみリクエスト先頭行とレスポンスステータス行を読み取り専用で検査する。`OPTIONS` プリフライトと `/favicon.ico` を除外し、期待パスへのアクセスかつ `error=` クエリなし・`200..399` 応答時のみ `CallbackObserved(hasOAuthError: false)` を発火する（非 HTTP / TLS / WebSocket は素通し）。
- **完了根拠の明確な分離**:
  - `.callbackObserved(hasOAuthError:)`: ローカルリダイレクト到達の観測（OAuth の UI を閉じるトリガー。ただし CLI のトークン交換成功そのものは保証しない）。
  - `.userConfirmed`: iPhone の確認シートでの本人承認。
  - `.cliExited(exitCode:)`: **元の CLI（`gh` / `gcloud` / `wrangler` 等）の終了コードだけが認証成功の確定証明**であり、認証成否を要求するワークフローでは CLI 終了結果に従う。
- **単一終端状態機械**: 依頼（TTL 15 分）と待機者（`porin wait`）の寿命を分離し、1 `requestId` につき終端遷移および秘密ファイル引き渡しを **1 回限り原子的** に行う（キャンセル済みの遅延完了や Mac 再起動後の再発行誤判定を防止）。

### 4-5. `ForwardGrant`・`BoundOrigin`・`UnprivilegedPort`・2FA サスペンド復帰

1. **`ProxyBindPlan` と `ForwardGrant` による最小権限化**:
   - `PortList` を自動で全バインドする仕様を**完全に廃止**する。
   - `ProxyBindPlan` は直和型で分離する：
     - `.externalAuth(callbackPorts: Set<UnprivilegedPort>)`: 外部認証サイト開覧中は、抽出した `callbackPorts` のみバインド（Chrome DevTools `:9222` や DB `:5432` 等への CSRF/ナビゲーション攻撃を構造的に遮断）。
     - `.localhostPreview(primary: UnprivilegedPort, explicitCompanions: Set<UnprivilegedPort>)`: 開発プレビュー時のみ、対象ポート＋ユーザーが UI や CLI で明示許可したコンパニオンポートのみバインド。
   - 送信時に Mac が端末・依頼・ポート・期限を束ねた **`ForwardGrant`（128-bit `grantId`）** を発行し、`STREAM_OPEN` のたびに検証する。依頼終了・期限切れ時は Mac 側で残存ストリームを即 `STREAM_RST` で閉じ、iOS 側リスナーも解放する。
2. **`UnprivilegedPort`（`1024...65535`）と `BoundOrigin` の原子性**:
   - `< 1024` 特権ポートのサイレント置換は `redirect_uri` 不一致や `Host` 破損を招くため削除し、`< 1024` が検出された場合は `.privilegedPortUnsupportedOnIOS(port)` として明示エラーを返す。
   - `BoundOrigin` は対象ポートについて **`127.0.0.1:<port>` と `[::1]:<port>` の双方**がバインド完了して初めて生成可能とし、片側でもポート競合等で失敗した場合は確保済みをロールバックして `SFSafariViewController` を開かない。
   - 実機テスト項目：Mac ローカルサーバーへの `localhost` / `127.0.0.1` / `[::1]` 3 表記、iCloud Private Relay オン/オフ（`localhost` にプロキシ介入が起きないかの確認）、HTTP/HTTPS、Cookie、CORS、Vite HMR を実機検証する（`NSAllowsLocalNetworking` はアプリ内通信用であり別プロセス `SafariViewService` の localhost 挙動とは分けて確認する）。
3. **2FA アプリ切替時のバックグラウンド復帰 & Accept & Hold**:
   - 認証中の `.background` 遷移時は `UIApplication.shared.beginBackgroundTask` で約 30 秒の猶予を確保し、短期の Authenticator / メールアプリ切替ではソケットを維持する。
   - 30 秒超のサスペンドから復帰した際は状態機械（`suspended` → `reconnecting` → `ready` / `restartRequired`）を回し、`willEnterForeground` で最優先にローカル `NWListener` を再確保したうえで、**トンネル再確立までの間（最大 8 秒）に到着したローカル TCP 接続を受信バッファへ一時保留（Accept & Hold）** してから Mac へ転送する。なお不完全切断等で既に消費済みか不明な OAuth コールバックの自動再送は行わず、`restartRequired` として元 CLI での再開始を案内する。

### 4-6. OAuth ポート抽出 & 非 root `libproc` の現実的仕様

- **URL 解析の厳格化**: `state` パラメータは不透明値として一切パースせず、既知の redirect 系パラメータ（`redirect_uri`, `callback`, `return_to`, `next`, `continue`, `url`）のみを深さ上限（例：2 段）・長さ上限付きで抽出する。以前の「直前に増えた LISTEN ポート差分を自動許可する推測」は競合誤認を防ぐため廃止（候補ヒント表示にとどめ、明示 `--port` 指定または Device Code に案内する）。
- **非 App Sandbox & 部分列挙**: `MacApp` は Developer ID / ローカル署名向けの **非 App Sandbox（`ENABLE_APP_SANDBOX = NO`）＋ Hardened Runtime（`ENABLE_HARDENED_RUNTIME = YES`）** とする。`LibprocPortScanner` は他 UID や保護プロセスの `EPERM` / `ESRCH` を正常系としてスキップし、`PortScanResult(ports:, isPartial:, skippedCount:)` として返す。

---

## 5. セキュリティ & ゼロ知識プライバシーモデル

### 5-1. 未登録接続の型分離・ヘッドレスペアリング・Keychain

- **2 段階のセッション型分離**:
  - `PairingSession`: 未登録 Peer は**ペアリング完了前の限定ウィンドウ（5 分・128-bit `pairingSecret`）中のみ**到達でき、`PairRequest` 以外の制御メッセージ・`GetRequest`・`STREAM_OPEN` は型レベルで一切受け付けない。`PairRequest` 受理と同時に `pairingSecret` を原子的に消費し、実接続相手の `Ed25519` 公開鍵と `pushPubKey` をピン留めする。
  - `AuthorizedSession`: Keychain ピン留め済みの `Ed25519` 相互署名ハンドシェイクを通過した接続のみ、依頼取得と `ForwardGrant` 転送を実行できる。
- **ヘッドレス Mac mini & 1 台 iPhone 対応**: `porin pair` CLI でターミナル QR とコピー用ペアリングチケット（**Mac の `Ed25519` 公開鍵を URI 内に直接固定**：`porin://pair?macPub=<ed25519>&secret=<128bit>&relay=<host>`）を出力でき、物理的に自分の iPhone カメラで撮れない環境でも安全にペアリングできる。さらに覗き見・先着登録防止のため、Mac（または信頼済み SSH セッション）上で相手端末名／指紋の確認承認を行えるようにする。
- **Keychain & 再起動境界**: 個人署名ビルドでは Data Protection Keychain（`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`）、OSS の Ad-hoc ビルドでは抽象化 `KeyStore`（暗号化ストア）へ切替可能とする。Mac mini 停電再起動後の **初回ログイン前状態は `hostNotReady`** として平文鍵退避を行わず、Phase 1 の対象運用を「初回 GUI ログイン済み・画面ロック可」と明確に定義する（無人自動復旧運用向けに FileVault + 自動ログイン／画面共有ガイドをドキュメント化）。

### 5-2. Zero-Knowledge APNs Push フロー（Phase 2・全 4 重防御）

```mermaid
sequenceDiagram
    participant Mac as MacApp
    participant Worker as Relay Worker (/v1/push + DO)
    participant APNs as Apple APNs
    participant NSE as iOS NSE (PorinCrypto)
    participant App as iOSApp

    Note over Mac,App: Pairing phase (over E2E WSS session)
    App->>Mac: Share APNs token + iOS X25519 pushPubKey

    Note over Mac,NSE: Push phase (Compact metadata only < 800B)
    Mac->>Mac: Build PushNotificationClaims (NO full URL; host + reqId only)
    Mac->>Mac: Seal & sign inside SealedPushBox with Mac Ed25519 SecretKey
    Mac->>Worker: POST /v1/push (macPub, ts, nonce, sig over full fields + bodyHash)
    Worker->>Worker: Fail-closed ALLOWED_MAC_IDS + Ed25519 verify + atomic DO nonce check
    Worker->>APNs: HTTP/2 Push (mutable-content: 1, < 800B total JSON)
    APNs->>NSE: Deliver opaque encrypted push
    NSE->>NSE: Verify pinned Mac Ed25519 BEFORE ChaChaPoly open + requestId dedup
    NSE->>App: Display rich notification (or generic fallback if locked -25308)
    App->>Mac: On tap: WSS reconnect -> GetRequest(reqId) -> fetch full URL
```

- **Fail-Closed 送信者認可**: Worker の `ALLOWED_MAC_IDS` は**必須設定**（空なら `403` で全拒否）。リクエスト申告鍵での自己署名は受け付けない。
- **完全署名 & 単一使用 nonce**: 署名対象を `(version || "push-v1" || method || path || apnsTokenHash || topic || env || ts || exp || nonce || sha256(body))` に一意化し、DO 側の短命 nonce ストアで原子的に 1 回限り消費して 60 秒以内のリプレイも完全に防ぐ。
- **APNs 4,096B 上限回避**: **`PushNotificationClaims` 型からフル `url` フィールド自体を構造的に排除** し、`requestId`, `macId`, `verifiedHost`（最大 253B）, `primaryPort`, `sourceApp`, `title`, `hasCopyCode` のみに限定する（暗号化・Base64 込みで常に 800B 未満）。タップ後に `GetRequest(requestId)` でフル URL を取得する。
- **`NSE`（24MB Jetsam 対応）& 送信元認証**: `iOSAppNotificationService` は純粋暗号パッケージ **`PorinCrypto` のみをリンク** し、`SealedPushBox.open(..., pinnedSenderVerifyKey:)` によりペア済み Mac の `Ed25519` 公開鍵で署名検証してから復号する（App Group 128 件リングバッファで重複排除、Before First Unlock `-25308` 時は汎用テキストへ安全フォールバック）。

### 5-3. ネットワーク到達範囲・ポート保護

- Mac の接続先は `127.0.0.1` / `[::1]` かつ有効な `ForwardGrant` 内ポートのみ許可。
- システム危険ポート（`22`, `445`, `548`, `5900`, `3283`）および外部サイト CSRF 対象になりやすいローカル開発デーモン（`9222` Chrome DevTools, `5432`, `6379`, `27017`, `11434` Ollama, `2375` Docker）を既定保護対象とする。

### 5-4. LLM 連携・プロンプトインジェクション & `SecretSink` 防御

- **`ValidatedHandoffURL` 値型**:
  - 外部認証 URL は **`https://` のみ** 許可し、`http://` は明示指定された loopback プレビュー・callback に限定する（`javascript:`, `file:`, カスタムスキームは拒否）。
  - **`userinfo`（`https://accounts.google.com@evil.example`）を含む URL を即時拒否**し、IDN（`xn--` Punycode）ホストは Punycode 表記を強制併記する。
- **MCP 任意パス書き込みの廃止 & `SecretSink`**:
  - サンドボックス脱出・`~/.zshrc` 等の上書き RCE を構造的に防ぐため、**MCP ツール引数から `secret_out_path` を完全に削除** し、`MacApp`（常駐デーモン）が任意パスへファイルを書き出す経路をなくす。
  - CLI 専用の **`--secret-out <path>`** は呼び出し元 CLI プロセス自身の権限下で `SecretSink`（`ExclusiveSecretFileWriter`）を通し、他者書き込み不可の `0700` ディレクトリ FD 配下に **`open(..., O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)`** で新規通常ファイルのみ排他作成する（失敗時は部分ファイルを即削除。なお同一 UID 上で動く別プロセスとの脅威境界は明記する）。
- **ローカルソケット保護 & クリップボード安全**:
  - Unix ドメインソケットは `~/Library/Application Support/porin/run/control.sock`（親 `0700`、ソケット `0600`）に置き、`accept` 時に `getpeereid()` で `peerUID == getuid()` を強制検証。CLI・MCP・URL ルーター共通の受付で頻度・同時保留数・入力長を制限する。
  - `--code` のコピーには `.localOnly: true`（Universal Clipboard 無線同期禁止）と 300 秒の自動期限を付与する。
- **Universal Link (`/r/:macShort/:reqId`) の副作用ゼロ化**:
  - プレビュー bot や未インストール端末が `https://<host>/r/...` を GET しても完全に副作用・識別子アクセスログを残さず、`:macShort` / `:reqId` は `/^[A-Za-z0-9_-]{1,64}$/` で厳格検証（違反 `400`）＋ `Referrer-Policy: no-referrer` ＋ `Cache-Control: no-store` ＋ 明示タップ `<a href="porin://r/...">` を返す。
  - `macShort` は検索ヒントに過ぎず、接続先検証は完全な `Ed25519` ピン留めで行う。アプリ側の `onOpenURL` は `pendingHandoff` キューに入り、トンネル `.authenticated` 到達時に 1 度だけ `GetRequest` を発行する（`porin link` 由来リクエストはリトライ時も Push を発火しない）。

---

## 6. Mac URL フック・ヘッドレス安全振り分け & LLM 連携

### 6-1. 2 系統の URL 捕捉（Phase 1 統合）

1. **macOS デフォルトブラウザルーター（Phase 1 から導入）**: `wrangler` や `stripe` など主要 CLI の多くが `$BROWSER` を無視して `/usr/bin/open`（LaunchServices 既定ブラウザ）を直接叩くため、Phase 1 から提供する。
   - **自己ループ防止 (`FallbackBrowser`)**: 転送先ブラウザ選定時に自アプリの `Bundle.main.bundleIdentifier` との不一致を型で強制し、起動時は実体存在と Bundle ID を再確認してから 1 回だけ `NSWorkspace.shared.open` を呼ぶ（不在時はシステム Safari へフォールバック）。初回登録は macOS のシステム確認ダイアログを伴うため、ヘッドレス Mac mini では画面共有経由で 1 度承認する手順を明記する。
2. **`$BROWSER` シム & `porin` CLI**: `export BROWSER="porin open"` やエージェント直叩き用。

### 6-2. ヘッドレス安全 `PresenceEvaluator`（`Auto / Phone / Mac`）

| 条件（上から優先判定） | 判定結果 | 理由 |
| :--- | :--- | :--- |
| モードが **`Mac`** | **Desktop Browser** | 明示ローカル指定 |
| モードが **`Phone`** | **iPhone (`porin`)** | ヘッドレス Mac mini 推奨の明示指定 |
| `CGSessionCopyCurrentDictionary() == nil` または `kCGSessionOnConsoleKey == false` または **オンライン覚醒ディスプレイ数 `== 0`** または **`SSH_CONNECTION` 下からの CLI 実行** | **iPhone (`porin`)** | ヘッドレス環境でのマウス微振動やセッション不在時の誤ローカル蒸発を構造的に防止 |
| モードが **`Auto`** かつ画面ロック中 または HID 無操作 >= 90 秒 | **iPhone (`porin`)** | 離席判定 |
| モードが **`Auto`** かつコンソール在席・ディスプレイ覚醒・ロック解除・HID < 90 秒 | **Desktop Browser** | PC 前にいるため即ブラウザ転送 |

### 6-3. オフラインフォールバック & 主要 CLI 実フロー受入表

| CLI | フロー種別 | `--code` 供給元・注意点 | 完了の正規証拠 |
| :--- | :--- | :--- | :--- |
| `gh auth login` | Device Code | 端末表示コード → CLI に `--code` 付与または手動入力 | `gh` プロセス終了コード `0` |
| `aws sso login --use-device-code` | Device Code | 既定 PKCE は同一端末前提のため `--use-device-code` を使用 | `aws` プロセス終了コード `0` |
| `wrangler login` | OAuth Loopback / Device | `/usr/bin/open` 経由捕捉（`CallbackObserved` 後 CLI 確認） | `wrangler` 終了コード `0` |
| `stripe login` | Pairing Code | `/usr/bin/open` + CLI 側コード照合 | `stripe` 終了コード `0` |
| `gcloud auth login` | OAuth Loopback / `--no-launch-browser` | 長大 URL 対策（Push ではなく `GetRequest` で取得） | `gcloud` 終了コード `0` |

### 6-4. LLM / エージェント連携インターフェース（CLI + 組み込み MCP）

```sh
# 1) チャット貼り付け用 Universal Link の即時発行（通知なし既定・<50ms）
porin link "https://github.com/login/device" \
  --title "GitHub CLI 認証" \
  --code "ABCD-1234" \
  --note "コードを入力して承認してください"
# => {"requestId":"req_01J...","link":"https://porin.gigaptera.com/r/523c7996/req_01J...","deepLink":"porin://r/523c7996/req_01J..."}

# 2) ローカル開発プレビュー（コンパニオンポートを明示指定）
porin link "http://localhost:5173" --title "Vite プレビュー" --companion-port 8080

# 3) 待機（キャンセル / タイムアウト時は非 0 終了）
porin wait req_01J... --timeout 300

# 4) CLI から 0700 管理ディレクトリ下へ 0600 排他新規作成でトークン回収（Phase 2）
mkdir -p ~/.config/porin/secrets && chmod 700 ~/.config/porin/secrets
porin open "https://dash.cloudflare.com/profile/api-tokens" \
  --title "Cloudflare API Token 作成" \
  --secret-prompt "作成したトークンを貼り付け" \
  --secret-out ~/.config/porin/secrets/cf_token_$(date +%s) \
  --wait --timeout 300
```

#### 組み込み stdio MCP サーバー（`porin mcp`・Phase 2・stdout は JSON-RPC 専用）

| MCP ツール名 | 主な引数 | 用途 |
| :--- | :--- | :--- |
| `handoff_create_link` | `url`, `title?`, `note?`, `copy_code?`, `companion_ports?`, `notify?` | チャット貼付用 Universal Link を即時発行（任意ファイル書き込み引数なし） |
| `handoff_open_url` | `url`, `title?`, `note?`, `copy_code?`, `companion_ports?`, `wait?`, `timeout_sec?` | Push 通知送信＋任意で完了待機 |
| `handoff_list_ports` | なし | 表示用の起動中 `localhost` 一覧（観測範囲付き）を取得 |
| `handoff_status` | `request_id` | 依頼の現在状態を取得 |

---

## 7. リポジトリ構成（`PorinCrypto` 分離・`Workers/relay` 1 本化）

```text
porin/
├── DESIGN.md                        # 本設計書 v2.0
├── Makefile                         # xcodegen / test / worker / lint 補助
├── project.yml                      # xcodegen 定義 (MacApp 既定非Sandbox + Hardened Runtime)
├── .github/
│   └── workflows/ci.yml             # CI（構造不変検証 / Swift / Relay テスト）
├── scripts/
│   └── verify_invariants.py         # 構造不変検証（Sandbox無効 / NSE依存 / Overlay禁止 / 契約テスト）
├── Config/
│   └── Config.xcconfig.example      # DEVELOPMENT_TEAM / RELAY_HOST / APP_GROUP テンプレート
├── Packages/
│   └── SharedKit/
│       ├── Package.swift            # 2ターゲット: PorinCrypto (極小) & SharedKit
│       ├── Sources/
│       │   ├── PorinCrypto/       # Ephemeral X25519+Ed25519, SealedPushBox (NSE専用極小)
│       │   └── SharedKit/
│       │       ├── Transport/       # TransportChannel, WebSocketRelayClient, PeerStore
│       │       ├── Protocol/        # MuxFrame (32KiB + 256KiB Credit), ControlMessage, HandoffOutcome
│       │       ├── Proxy/           # DualStackLoopbackProxy (Accept&Hold), BoundOrigin, ForwardGrant
│       │       ├── Security/        # ValidatedHandoffURL, UnprivilegedPort, SecretSink
│       │       └── Discovery/       # RedirectUriPortExtractor (非state・深さ制限)
│       └── Tests/SharedKitTests/    # 暗号・バックプレッシャー32MB+Ping・タップ・Accept&Hold 契約テスト
├── Apps/
│   ├── MacApp/
│   │   ├── MacApp.swift             # MenuBarExtra (LSUIElement = true) + Settings + Diagnostics
│   │   ├── Routing/                 # DefaultBrowserRouter (FallbackBrowser), PresenceEvaluator, LocalSocketServer
│   │   ├── Ports/                   # LibprocPortScanner (非Sandbox・部分列挙)
│   │   └── Views/                   # MenuBarPopoverView, SettingsView, PairingView
│   ├── iOSApp/
│   │   ├── iOSApp.swift             # pendingHandoff + 2FAサスペンド復帰状態機械
│   │   ├── Browser/                 # PreLaunchConfirmView, SafariSheetView (重ねUIなし), PostDismissView
│   │   ├── Pairing/                 # QRScannerView + PasteTicketSheet
│   │   └── Views/                   # HomeView, DiagnosticsView, PortRowView, ToastBanner
│   └── iOSAppNotificationService/
│       └── NotificationService.swift # PorinCrypto のみリンク (署名検証 + 128件重複排除)
├── CLI/
│   └── porin/                     # pair / link / open / wait / ports / mcp (stdio)
├── Docs/
│   ├── SKILL.md                     # ポータブル LLM スキルテンプレート
│   └── HEADLESS_MAC_SETUP.md        # 自動ログイン・初回画面共有承認・fdesetup 手順
└── Workers/
    └── relay/
        ├── package.json
        ├── wrangler.toml.example    # DO + locationHint:apac + ALLOWED_MAC_IDS 必須テンプレート
        ├── .dev.vars.example
        ├── test/                    # DO Hibernation・エッジ認証・/r/ XSS・APNs 署名検証テスト
        └── src/
            └── index.ts             # DO WS Hibernation + 静的 AASA (/r/*) + /v1/push (Phase 2)
```

---

## 8. 再編後フェーズ別実装計画 & MVP カットリスト

### MVP から今すぐ削減したもの（シンプル化・過剰機能カット）

- `IrohLib.xcframework`（Option A）→ **Option B（Cloudflare DO + 純正 `CryptoKit`）へ置換**
- Dynamic Island Live Activity → **削除**
- `PortList` 全ポート自動同時バインド & `< 1024` 動的ポート置換 → **廃止（`ForwardGrant` + `UnprivilegedPort`）**
- `libproc` 新規 LISTEN 差分からの callback ポート自動推測 → **廃止（明示 `--port` / `redirect_uri` のみ）**
- MCP の `secret_out_path` 任意ファイル書き込み → **廃止（CLI の排他 `SecretSink` のみ）**

### Phase 1: 自宅 Mac mini ↔ 外出先 T3 実用開通 + 国内回線実測

**成果物**:
- `Workers/relay`: DO WebSocket Hibernation（エッジ事前認証＋`serializeAttachment` 復元＋AutoResponse Ping）＋ **静的 `/.well-known/apple-app-site-association`（`/r/*` Universal Link 前倒し）** ＋ XSS 防御済みフォールバック HTML。
- `PorinCrypto` & `SharedKit`: Ephemeral `X25519` + `Ed25519` ハンドシェイク、単調増加 Nonce、`32 KiB` 多重化＋`256 KiB` クレジット流量制御、`ForwardGrant`、`BoundOrigin`、Accept & Hold 付き Dual-Stack Loopback Proxy、非破壊 HTTP 先頭行タップ、`ValidatedHandoffURL`。
- `MacApp` & `CLI/porin`: 非 App Sandbox + Hardened Runtime、**デフォルトブラウザルーター（自己ループ防止込み）**、ヘッドレス安全 `PresenceEvaluator`、`porin pair`（QR＋ペーストチケット両対応）、`porin link`、`porin open --wait --code`、`porin wait`、`libproc` 表示専用スキャン。
- `iOSApp`: ホーム画面＋診断画面分離、QR/ペーストペアリング、`pendingHandoff` Universal Link 受信、事前確認カード＋`.localOnly` 自動コピー、`SFSafariViewController`（重ね UI なし＋自動 `dismiss`）、2FA サスペンド復帰状態機械。

**完了検証基準**:
1. `xcodegen generate` および `MacApp`（`macosx`）/ `iOSApp`（`iphonesimulator`, `iphoneos`）のビルド成功＋`scripts/verify_invariants.py` / `make check`（非 Sandbox・重畳禁止等）通過。
2. `swift test --package-path Packages/SharedKit` にて、暗号ハンドシェイク・Nonce リプレイ拒否・**低速受信模擬 32 MB 転送＋`Ping` 並行のバックプレッシャー契約テスト**・**非破壊 HTTP タップ 4 パターン（`OPTIONS`/`favicon`/`error=access_denied`/正常）契約テスト**・Accept & Hold 再接続テスト全件 Pass。
3. Worker テストにて `/r/` パラメータ XSS 拒否（`400`）・AASA JSON 応答・エッジ事前認証拒否（`403`）・DO Hibernation 復帰 Pass。
4. **実機 E2E ＆ 国内回線ベンチマーク**: 自宅 Mac mini ↔ 外出先 iPhone（自宅 LAN / 4G・5G / UDP 遮断 Wi-Fi / 回線切替）で、① 実用リンクタップ起動〜初期表示 p50/p95 計測、② `wrangler login` 等の callback CLI 1 本 + `gh auth login` Device Code 1 本（成功・拒否・期限切れ）、③ フロント＋API コンパニオン＋Vite HMR、④ 2FA アプリ 15 秒切替後の復帰完走を確認。

### Phase 2: Zero-Knowledge APNs Push + MCP + 秘密回収 + TestFlight

**成果物**:
- `Workers/relay` `/v1/push`（`ALLOWED_MAC_IDS` 必須・完全署名＋DO 原子的単一使用 nonce 消費・APNs HTTP/2）＋ `iOSAppNotificationService`（`PorinCrypto` のみリンク・固定メタデータ `< 800B`・ピン留め Mac 署名検証・128 件重複排除）。
- `porin mcp`（stdio MCP サーバー、任意パスなし）、CLI `SecretSink`（`O_CREAT|O_EXCL|O_NOFOLLOW` `0600`）、`Docs/SKILL.md`、TestFlight 配布。

### Phase 3: OSS 公開 & Linux / 拡張

**成果物**: Linux CLI エージェント（標準 WSS + 同一 E2EE/多重化プロトコル）、任意 Bonjour LAN 直接接続、セルフホスト手順書・LICENSE。

---

## 9. 確定プロジェクト設定（ユーザー承認済み）

1. **表示・プロダクト名**: `porin`（小文字統一 / CLI: `porin` / URL Scheme: `porin://`）
2. **リポジトリパス**: `<repo-root>`
3. **Bundle ID プレフィックス**: `com.gigaptera.porin`
4. **Cloudflare Worker ホスト**: `porin.gigaptera.com`
