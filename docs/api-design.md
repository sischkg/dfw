# DFW 公開API設計

DFWの公開APIの形に関する決定事項。要件は [requirements.md](requirements.md)、依存ライブラリの棚卸しは [dnsmsg-audit.md](dnsmsg-audit.md) を参照。

本書は [todo.md](todo.md) の未決定項目「公開APIの形」の決定内容を記録する。シグネチャは方針を示すものであり、実装時に細部（命名・引数順・補助型）を調整しうる。

---

## 1. 応答モデル: ResponseWriter 方式

ハンドラは `ResponseWriter` を受け取り、そこへ応答を書き込む（miekg/dns・net/http と同じ流儀）。

採用理由:

- AXFR の「1要求 → 複数メッセージ順次送信」を、`Reply` の複数回呼び出しで自然に表現できる。
- 遅延・ドロップ・生バイト応答・応答ごとの正常化抑止といった低レベル制御を、戻り値型に押し込まずに表現できる。
- Go の主要 DNS ライブラリ（miekg/dns）利用者にとって馴染みのある形。

```go
type Handler interface {
    // 応答を書き込まずに非nilのerrを返した場合、フレームワークが既定応答
    // (SERVFAIL) を送る。既定応答は設定で上書き・無効化できる。
    ServeDNS(w ResponseWriter, r *Request) error
}

type HandlerFunc func(w ResponseWriter, r *Request) error
```

---

## 2. Request: リクエスト情報の受け渡し

```go
type Request struct {
    Message    *dnsmsg.Message   // 解析済みクエリ
    Raw        dnsmsg.WireFormat // 受信した生 wireformat
    Transport  Transport         // UDP / TCP
    LocalAddr  netip.AddrPort    // 送信先（受信側）アドレス・ポート
    RemoteAddr netip.AddrPort    // 送信元アドレス・ポート
    TSIG       *TSIGResult       // TSIG検証結果・使用鍵（TSIGなしは nil）
    EDNS       *EDNSInfo         // UDPペイロードサイズ・DOビット・version（EDNSなしは nil）
}

type Transport int

const (
    UDP Transport = iota
    TCP
)
```

要件が求める「送信元/先アドレス・ポート、受信WireFormat」を満たす。TSIG/EDNS は解釈済みの補助情報として渡し、利用者は `Message` から直接参照することもできる。

---

## 3. ResponseWriter: 応答の書き込み

```go
type ResponseWriter interface {
    // 正常経路。フレームワークが COUNT設定・EDNSサイズ上限/TC切り詰め・
    // TSIG署名を行い WireFormat に変換して送信する。
    // AXFR では複数回呼び出すと同一TCP接続上で順次送信する。
    Reply(m *dnsmsg.Message, opts ...ReplyOption) error

    // 生バイト応答。一切の検証・加工を行わず送信する。
    // TCPでは先頭2オクテットの長さフィールドも含めて任意指定できる
    // （長さと実データを不整合にできる）。
    ReplyRaw(b []byte) error

    // 応答を指定時間遅延させる（次の送信に適用）。
    Delay(d time.Duration)

    // 応答を返さない（ドロップ）。
    Drop()
}
```

### 正常化抑止（低レベルインターフェース）

フレームワークが通常行う正常化処理を、応答ごとに `ReplyOption` で抑止する。既定ではすべて有効。

```go
type ReplyOption func(*replyOptions)

func WithoutCountFixup() ReplyOption // セクション長からの COUNT 自動設定を抑止
func WithoutEDNS() ReplyOption       // EDNS処理・サイズ上限判定・TC切り詰めを抑止
func WithoutTSIG() ReplyOption       // TSIG署名を抑止
func WithoutNormalize() ReplyOption  // 上記すべてを抑止（素の Message→WireFormat 変換のみ）
```

- `Message→WireFormat 変換を利用者自身が実行する`需要は、利用者が `dnsmsg` の変換機能で `[]byte` を組み立て、`ReplyRaw` で送ることで満たす（不正な圧縮ポインタ・長すぎるラベル等）。
- ヘッダ・フラグ・OPCODE・RCODE・Question の任意操作は、利用者が `dnsmsg.Message` の公開フィールドを設定し `Reply(..., WithoutNormalize())` もしくは `ReplyRaw` で送ることで満たす。

---

## 4. サーバのライフサイクルと Config

```go
type Server struct { /* 非公開フィールド */ }

func New(cfg Config, h Handler) (*Server, error)

// 待受を開始する（非ブロッキング）。各Listenerの起動に失敗したらエラー。
func (s *Server) Start() error

// graceful shutdown。ログ・クエリ/リプライログのフラッシュを確実に行う。
// TCP接続（AXFR含む）は切断してよい。ctx 期限で打ち切る。
func (s *Server) Shutdown(ctx context.Context) error
```

- シグナル（SIGTERM/SIGINT 等）・systemctl stop による停止の配線は項目8で詳細化する。本APIは停止関数（`Shutdown`）を提供する。
- daemon化は提供しない。

### Config

```go
type Config struct {
    // 未指定なら 0.0.0.0:53, [::]:53 の UDP+TCP
    Listeners []ListenConfig

    // TCP接続管理
    MaxTCPConns    int           // 既定 20
    TCPIdleTimeout time.Duration // 既定 1s

    // EDNS
    DefaultEDNSUDPSize uint16 // 既定 1232

    // 鍵・アクセス制御
    TSIGKeys   TSIGKeyStore
    DNSSECKeys DNSSECKeyStore
    AXFRACL    AXFRPolicy // 未指定はデフォルト拒否

    // 既定応答の上書き・無効化
    DefaultResponses DefaultResponseConfig

    // 運用
    Logger  *Logger       // 出力先: stdout/stderr/syslog
    Metrics MetricsConfig // Prometheus・定期ログ出力・Namespace(既定 dfw)
}

type ListenConfig struct {
    Transport Transport
    AddrPort  netip.AddrPort
}
```

- `TSIGKeyStore` / `DNSSECKeyStore` / `AXFRPolicy` / `Logger` / `MetricsConfig` の詳細は、対応する未決定項目（TSIG詳細・DNSSEC詳細・ログ・統計）の決定時に確定する。
- 設定はプログラム内指定のみ。設定ファイルは対象外。

---

## 5. NOTIFY 送信

クエリ応答とは独立した送信APIとして提供する（利用者が明示的に実行）。

```go
// セカンダリへ NOTIFY を送信する。
// cb が nil ならリプライ待ち受けを行わない。
// タイムアウト時も cb を呼び、リプライ受信と区別できる。
func (s *Server) SendNotify(
    dst netip.AddrPort,
    transport Transport,     // UDP / TCP を利用者が指定
    msg *dnsmsg.Message,     // 利用者が作成
    timeout time.Duration,
    cb NotifyCallback,
) error

type NotifyCallback func(reply *dnsmsg.Message, err error) // err=timeout等
```

送受信は DFW 自前のトランスポート実装で行う（dnsmsg の送信機能 `SendQuery`/`Exchange`/`SendQueryWithTimeout` は使わない）。dnsmsg はメッセージの解析・組み立て・シリアライズにのみ用いる。OPCODE=NOTIFY の数値設定なども DFW 側で行う。

---

## 6. トランスポートの実装方針

UDP/TCP の待受・送受信（クエリ応答・AXFR・NOTIFY のいずれも）は **DFW が自前で実装する**。dnsmsg のクライアント送信機能（`SendQuery`/`Exchange`/`SendQueryWithTimeout` 等）は使用しない。dnsmsg は以下に限って利用する:

- DNSメッセージの解析（`ParseWireFormat`）・組み立て（`Message` 操作）・シリアライズ（`WriteWireFormat`）
- EDNS0・TSIG・DNSSEC のメッセージ処理
- JSON/base64 変換（クエリ/リプライログ用）

ソケット処理の具体方針（単一ソケット／SO_REUSEPORT、accept ループ構成など性能に関わる部分）は未決定項目「ソケット処理方針」で確定する。

---

## 7. モジュール・パッケージ構成

- **モジュールパス**: `github.com/sischkg/dfw`
- **go.mod の最小Goバージョン**: `1.27`（要件の開発・テスト環境 Go 1.27.5 に合わせる。テストは Linux / この環境のみで行う）
- **公開パッケージの分割方針**: ルート単一公開パッケージ `dfw` に公開APIを集約し、実装詳細は `internal/` に隠す（net/http 流）。

```
github.com/sischkg/dfw          ← 公開パッケージ dfw
                                   Server, Config, Handler, HandlerFunc,
                                   ResponseWriter, Request, Transport,
                                   ReplyOption, TSIGKeyStore, DNSSECKeyStore,
                                   AXFRPolicy, Logger, MetricsConfig, NotifyCallback ...
  internal/transport/           ← UDP/TCP 自前実装（Listen・接続管理・並行処理）
  internal/...                  ← COUNT算出・TC切り詰め・鍵ストア内部・統計 等
  examples/loadbalancer/        ← サンプル（DNSロードバランス用サーバ）
  examples/resolver-test/       ← サンプル（フルリゾルバ動作確認用サーバ）
  skeleton/                     ← スケルトン（雛形）
```

- 利用者の import は原則 `dfw` 一つで済む。
- `internal/` 配下は外部 import 不可（Go の internal 規則）で、実装の自由度を保つ。
- `examples/` 配下のディレクトリ名・構成は提供物の作成時に確定する。

---

## 8. DNSSEC 詳細

### 対応アルゴリズム

dnsmsg の `SupportedDNSSECAlgorithms()` と同じ全セットを採用する:
**5 (RSASHA1), 7 (RSASHA1-NSEC3-SHA1), 8 (RSASHA256), 10 (RSASHA512), 13 (ECDSAP256SHA256), 14 (ECDSAP384SHA384), 15 (ED25519)**。

- 非推奨の RSASHA1 系(5,7)も含める。フルリゾルバの異常動作検証という用途上、古いアルゴリズムへの応答生成も価値があるため。
- ED448 (16) は dnsmsg が非対応のため対象外。

### 鍵の読み込み

- `dnssec-keygen` が生成する `.key`/`.private` を読み込む。
- dnsmsg の `ReadDNSSECKeyPair(baseName)`（basename指定）/ `ReadDNSSECKeyFiles(keyFile, privateFile)`（個別指定）を利用。
- KSK(flags 257)/ZSK(flags 256)/CSK を区別して複数読み込める。集合管理は DFW の `DNSSECKeyStore` が担う。

```go
type DNSSECKeyStore interface {
    // basename（例 "Kexample.com.+013+12345"）で .key/.private の対を読み込む
    AddKeyPair(baseName string) error
    // ファイルを個別指定
    AddKeyFiles(keyFile, privateFile string) error
    // 用途別の鍵取得（署名配線に使用）
    Keys() []*dnsmsg.DNSSECKey
}
```

### オンライン署名の RRSIG 有効期間（既定値）

- 既定: **inception = now − 1h**（時計ずれ考慮）、**expiration = now + 30d**（BIND 的な現実的値）。
- dnsmsg の `DNSSECSignOptions`（Inception=0→現在時刻、Expiration=0→無期限）をそのまま使わず、DFW が上記の既定を明示的に設定する。
- 署名呼び出しごとに利用者が上書きできる（異常応答テスト用に期限切れ・未来開始も指定可能）。

### NSEC3 パラメータの指定方法

構造体で指定し、既定は RFC 9276 の推奨値とする。

```go
type NSEC3Params struct {
    Hash       uint8  // 1 = SHA-1（現状唯一の定義値）。既定 1
    Iterations uint16 // 既定 0（RFC 9276）
    Salt       []byte // 既定 空（RFC 9276）
    OptOut     bool   // 既定 false
}
```

- NSEC3 応答・ゾーン NSEC3 署名は dnsmsg の `RecordNSEC3` / `RecordNSEC3PARAM` / `Zone.SignNSEC3` を用いて生成する。
- 異常応答テスト用に、誤った iterations/salt/ハッシュや不整合チェーンを利用者が指定・構成できる。

---

## 9. TSIG 詳細

### 対応アルゴリズム

dnsmsg の `SupportedTSIGAlgorithms()` が返す全セットを採用する（HMAC-MD5 を含む HMAC-SHA 一式）。非推奨の HMAC-MD5 も含めるのは、DNSSEC アルゴリズムの決定（§8）と同様、リゾルバ・セカンダリの挙動検証という用途に有用なため。

- 鍵・署名・検証は dnsmsg（`TSIGKey` / `NewTSIGKeyFromString` / `Message.SignTSIG` / `VerifyTSIG`）を用いる。
- 鍵の集合管理（鍵名→鍵）は DFW の `TSIGKeyStore` が担う。
- 検証失敗時は `TSIGErrorBadKey/BadSig/BadTime` 等に応じて BADKEY/BADSIG/BADTIME で応答する。
- AXFR のマルチメッセージ TSIG は `TSIGOptions.TimersOnly`（RFC 8945 5.3.1）で対応。

### fudge の既定値

- 既定: **300 秒**（dnsmsg の `TSIGDefaultFudge = 300` に合わせる。RFC 8945 でも一般的な値）。
- 検証・署名時に利用者が上書きできる（異常応答テスト用に過大・過小な fudge も指定可能）。

---

## 10. ログの実装方針

### ライブラリ

標準ライブラリの **`log/slog`** を採用（構造化ログ。最小Goバージョン 1.27 で利用可能）。slog を公開面に出し、DFW が出力先に応じた `slog.Handler` を構築する。利用者にはハンドラ内で同じストリームに書けるよう `*slog.Logger` を提供する。

### ログレベル

slog 標準の **Debug / Info / Warn / Error** の4段階。性能要件の「エラー以外を出力しない」モードは `Level = slog.LevelError` で表現する。

### 出力先と設定

```go
type LogConfig struct {
    Output         LogOutput       // Stdout / Stderr / Syslog
    Level          slog.Level      // 既定 Info
    Format         LogFormat       // Text / JSON（既定 Text）
    SyslogFacility syslog.Priority // Output=Syslog のとき。既定 LOG_DAEMON
}

type LogOutput int
const (
    LogStdout LogOutput = iota
    LogStderr
    LogSyslog
)
```

- 出力先は要件どおり stdout / stderr / syslog のいずれか。
- syslog は `log/syslog` を用い、ファシリティの既定は **`LOG_DAEMON`**（デーモン向けの一般的ファシリティ）。利用者が変更可能。
- クエリ/リプライログ（JSON/base64）は本ログとは別経路で出力する（詳細は該当項目で確定）。

---

## 11. 統計 / Prometheus の実装方針

### クライアントライブラリ

**`prometheus/client_golang`** を採用する。カスタムレジストリを用い、要件の命名規約（プレフィックス既定 `dfw`、counter は `_total`、単位は基本単位、QTYPE/RCODE/transport はラベルで区別）に沿ってメトリクスを自前定義する。5000qps 程度ならオーバーヘッドは許容範囲と判断。

### 未知QTYPE / RCODE のラベル表現

ラベルのカーディナリティを有界化するため、**既知の値はニーモニック、未知の値は単一バケットに丸める**。

- QTYPE: 既知は `qtype="A"` 等、未知は `qtype="UNKNOWN"`。
- RCODE: 既知は `rcode="NOERROR"` 等、未知は `rcode="UNKNOWN"`。

性能計測ではランダムなクエリ内容（ランダム QTYPE 等）が送られうるため、未知値を丸めないとラベルのカーディナリティが爆発し Prometheus のアンチパターンになる。これを回避する。

### 公開メトリクス（要件の統計項目のマッピング）

命名規約に従い、論理項目をラベルで集約する。主なもの:

- `dfw_queries_total{transport,qtype}` / `dfw_replies_total{transport,rcode}`
- `dfw_tcp_connections`（gauge, 現在値）/ `dfw_tcp_connections_peak`（gauge, ピーク値。利用者がリセット可、定期出力時の自動リセットはオプション）
- `dfw_zone_transfers_total`
- `dfw_edns_queries_total` / `dfw_tsig_queries_total` / `dfw_do_queries_total`
- `dfw_dnssec_signs_total`（署名機能の呼び出し回数）
- `dfw_query_size_bytes_total` / `dfw_reply_size_bytes_total`

### 利用者による独自メトリクスの追加

フレームワーク標準の統計に加えて、利用者がアプリ固有の値（例: ゾーンごとのクエリ数）を公開できる拡張点を設ける。`prometheus/client_golang` を公開依存として採用済みなので、**利用者が自前の `prometheus.Collector` を登録できる**のが最も素直で強力なインターフェースと判断した。独自の抽象型は増やさない。

- `MetricsConfig.Collectors []prometheus.Collector` に列挙した collector を、フレームワークのレジストリに標準メトリクスと並べて登録し、同一の `/metrics` で公開する。
- 名前空間・名前・ラベルは利用者が完全に制御する（`Namespace` はフレームワーク標準メトリクスのみに適用）。名前衝突・重複登録・`nil` は `Start` がエラーで報告する（黙殺しない）。
- 値の更新はハンドラ内で行う。ハンドラは任意の値（collector への参照）をクロージャで保持できるため、フレームワーク側に更新用 API は設けない。
- 定期ログ出力はフレームワーク標準項目のみを対象とする（独自メトリクスは `/metrics` で参照する前提。ログ項目はハードコードであり、カーディナリティ無制限なラベル付き値をログに混ぜない方針）。

### 公開設定

```go
type MetricsConfig struct {
    Enabled     bool
    Listeners   []netip.AddrPort // 既定 127.0.0.1:9153, [::1]:9153
    AllowFrom   []netip.Prefix   // 接続元IP制限。未指定は 127.0.0.1, ::1
    Namespace   string           // メトリクス名プレフィックス。既定 dfw
    Collectors  []prometheus.Collector // 利用者が追加する独自メトリクス
    LogInterval time.Duration    // 定期ログ出力間隔。既定 1分
    ResetPeakOnLog bool          // 定期出力時にピーク値を自動リセット。既定 false
}
```

---

## 12. シグナルの扱い

### 対応シグナル

- **SIGTERM**（systemctl stop が送る）と **SIGINT**（Ctrl-C）を捕捉し、graceful shutdown（§4 `Shutdown`）を起動する。
- **SIGHUP によるリロードは対象外**とする。設定はプログラム内指定・設定ファイルは対象外（要件）であり、リロードの対象が明確でないため。将来の設定ファイル化の際に再検討する。

### ハンドラの設置

- フレームワークが既定で SIGTERM/SIGINT のハンドラを設置し、受信時に自動で graceful shutdown を行う。
- Config で opt-out でき、その場合は利用者が自前でシグナルを受けて `Shutdown(ctx)` を呼ぶ。

```go
type Config struct {
    // ... 既出のフィールド ...

    // 既定 true。true なら DFW が SIGTERM/SIGINT を捕捉して自動 Shutdown。
    // false なら利用者が自前でシグナルを処理する。
    HandleSignals bool
}
```

- graceful shutdown の内容は §4 のとおり（ログ・クエリ/リプライログのフラッシュを確実に行い、TCP接続は切断してよい）。

---

## 13. ソケット処理方針（性能に影響）

### UDP

**`SO_REUSEPORT` を使える環境（Linux 等）では複数ソケット戦略を用い、使えない環境では単一ソケットにフォールバックする**。どちらでも動作することを要件とする（性能試験は Linux のみでよい）。

- SO_REUSEPORT 利用時: 同一アドレスに N 個のソケットを bind し、カーネルがフロー分散する。各ソケットを専用 goroutine で受信・処理し、コアにマップする。N は設定可能で既定は `runtime.GOMAXPROCS(0)`。
- SO_REUSEPORT 非対応時: 単一の UDP ソケットを複数のリーダ goroutine で読み処理する（機能は同じ、スケールのみ劣る）。
- 利用可否は起動時に検出し、不可なら自動でフォールバックする。利用者が明示的に単一ソケットを選ぶオプションも設ける。
- **宛先アドレスの取得（IP_PKTINFO）**: ワイルドカード（0.0.0.0 / [::]）やマルチホーム環境でも `Request.LocalAddr` が実際の宛先アドレスになるよう、`IP_PKTINFO` / `IPV6_RECVPKTINFO`（`golang.org/x/net/ipv4`・`ipv6`）で受信時に宛先アドレスと到着インターフェースを取得する。応答も同じ送信元アドレス・インターフェースから返す。取得できない環境ではバインドアドレスにフォールバックする。

```go
type UDPConfig struct {
    ReusePort bool // SO_REUSEPORT を使うか。既定 true（使えない環境では自動フォールバック）
    Sockets   int  // ReusePort 時のソケット数。0 で GOMAXPROCS
}
```

### TCP

性能計測対象外（計測は UDP のみ）。素直な構成とする:

- リスナごとに accept ループを 1 本持つ。
- 接続を受け付けるたびに goroutine を起動し、同時接続数を `MaxTCPConns`（既定 20）のセマフォで制限する。上限超過は受理せず閉じる。
- 1 接続 1 クエリ（応答後に接続を閉じる）。AXFR のみ例外で、同一接続上に複数メッセージを順次送信し、全送信後に閉じる。
- アイドルタイムアウト（既定 1 秒）はクエリ受信待ち・リプライ送信待ちに適用。AXFR 転送中は適用しない。

### 処理の並行モデル

要件により並行処理方式（per-query goroutine / ワーカプール等）は実装に委ねる。性能目標（5000qps、drop率1%以下）を満たす範囲で実装時に選択・調整する。

---

## 14. テスト方針

### 単体テスト

Go 標準 `testing` によるテーブル駆動テスト。COUNT算出・TC切り詰め・EDNSサイズ判定・既定エラー応答・TSIG/DNSSEC配線・AXFRアクセス制御・鍵ストアなどを対象とする。

### 結合テスト

サーバを起動し実クエリで検証する。**プログラムクライアントと dig/delv の両方**を用いる。

- プログラムクライアント: Go 製のテストクライアント（自前トランスポート or テスト用クライアント）で応答内容を詳細にアサートし、CI で自動実行する。
- dig / delv: 実相互運用の確認に用いる。特に delv で DNSSEC 検証挙動を確認する。devcontainer に `dnsutils`（BIND 付属）を追加する。

### CI

**GitHub Actions** を使用する（`ubuntu-latest`、Go 1.27。テストは Linux のみ）。

- ジョブ: `gofmt` チェック → `go vet` → **`golangci-lint`**（staticcheck を含む集約リンタ）→ `go build` → `go test`（単体＋結合）。
- 結合テストの dig/delv 用に、runner へ `dnsutils` を apt で導入する。
- **性能試験（dnsperf）は CI の合否ゲートに含めない**。計測環境が「本PC」であり CI runner の性能は代表性がないため、ローカル/手動で実施する。

### 性能計測

**`dnsperf`** を用いる。要件の計測条件（UDP、ランダムクエリ、同時並列数30）で qps と drop 率を計測し、drop 率 1% 以下かつ 5000qps 程度の達成を確認する。devcontainer に `dnsperf` を追加する。計測は Linux のみで行う。
