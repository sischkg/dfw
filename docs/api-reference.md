# API リファレンス

パッケージ `github.com/sischkg/dfw` の公開 API 一覧です。使い方の解説は [使用方法ガイド](guide.md)、導入は [Getting Started](getting-started.md) を参照してください。

このリファレンスはソースのドキュメントコメントに基づきます。常に最新の正本は `go doc` です。

```sh
go doc github.com/sischkg/dfw          # 概要
go doc -all github.com/sischkg/dfw     # 全詳細
go doc github.com/sischkg/dfw.Server   # 型単位
```

- [定数](#定数)
- [サーバ](#サーバ)
  - [Server](#server) / [New](#func-new)
- [設定](#設定)
  - [Config](#config) / [ListenConfig](#listenconfig) / [UDPConfig](#udpconfig) / [DefaultResponseConfig](#defaultresponseconfig)
  - [LogConfig](#logconfig) / [MetricsConfig](#metricsconfig) / [QueryLogConfig](#querylogconfig) / [AXFRPolicy](#axfrpolicy)
- [ハンドラと入出力](#ハンドラと入出力)
  - [Handler](#handler) / [HandlerFunc](#handlerfunc) / [Request](#request) / [ResponseWriter](#responsewriter) / [ReplyOption](#replyoption)
  - [EDNSInfo](#ednsinfo) / [TSIGResult](#tsigresult)
- [鍵ストア](#鍵ストア)
  - [TSIGKeyStore](#tsigkeystore) / [DNSSECKeyStore](#dnsseckeystore) / [NSEC3Params](#nsec3params)
- [ゾーン](#ゾーン)
  - [ZoneSet](#zoneset)
- [列挙型](#列挙型)
  - [Transport](#transport) / [LogOutput](#logoutput) / [LogFormat](#logformat) / [SyslogFacility](#syslogfacility) / [QueryLogFormat](#querylogformat)
- [コールバック](#コールバック)
  - [NotifyCallback](#notifycallback)

---

## 定数

### デフォルト値

```go
const (
	DefaultMaxTCPConns      = 20            // TCP 同時接続数の既定上限
	DefaultTCPIdleTimeout   = time.Second   // TCP アイドルタイムアウトの既定
	DefaultEDNSUDPSize      uint16 = 1232   // OPT なしクエリへの既定 UDP 応答上限
	DefaultMetricsNamespace = "dfw"         // Prometheus メトリクス名の既定プレフィックス
	DefaultStatsLogInterval = time.Minute   // 統計ログの既定間隔
)
```

### RRSIG 有効期間（オンライン署名）

```go
const (
	DefaultRRSIGInceptionSkew = time.Hour       // 生成 RRSIG の inception を now からどれだけ前に置くか
	DefaultRRSIGValidity      = 30 * 24 * time.Hour // now からの有効期間
)
```

### バージョン

```go
const Version = "0.0.0-dev" // DFW フレームワークのバージョン
```

---

## サーバ

### Server

```go
type Server struct { /* 非公開フィールド */ }
```

稼働中の DNS サーバ。`New` で生成し、`Start` で開始、`Shutdown` で停止します。

#### func New

```go
func New(cfg Config, handler Handler) (*Server, error)
```

`cfg` と `handler` から `Server` を作ります。ソケットは開きません（`Start` で開きます）。`handler` は非 nil 必須です。

#### メソッド

```go
func (s *Server) Start() error
```
全リスナを開いて配信を開始します。リスナが開けたら返り、配信は背後で継続します。1 つでも開けなければ、開いた分を閉じてエラーを返します。

```go
func (s *Server) Shutdown(ctx context.Context) error
```
graceful shutdown: リスナを閉じ、メトリクスエンドポイントと定期ログを止め、ログをフラッシュし、配信 goroutine の終了を（`ctx` の範囲で）待ちます。処理中の UDP クエリは未応答になり得、TCP 接続（AXFR 含む）は切られ得ます。

```go
func (s *Server) Done() <-chan struct{}
```
サーバが完全に停止したときに閉じられるチャネルを返します。フレームワークのシグナルハンドリングに任せる場合、`srv.Start(); <-srv.Done()` で停止までブロックできます。

```go
func (s *Server) Addrs() []ListenConfig
```
実際に待ち受けているアドレスを返します（ポート 0 でエフェメラルポートを使ったときに有用）。`Start` の後で有効です。

```go
func (s *Server) SendNotify(dst netip.AddrPort, transport Transport, msg *dnsmsg.Message, timeout time.Duration, cb NotifyCallback) error
```
`dst` へ `transport` で NOTIFY を送ります。呼び出し側が `msg` を作り、フレームワークが opcode・query ビット・セクション数を設定します。`cb` が nil なら応答を待ちません。非 nil なら `timeout` まで待って `cb` を呼び、タイムアウト時は nil reply + タイムアウトエラーで呼びます。

```go
func (s *Server) Logger() *slog.Logger
```
サーバのロガーを返します（ハンドラが同じストリームに出力するため）。

```go
func (s *Server) Stats() *stats
```
ライブ統計を返します（参照とピークリセット用）。

```go
func (s *Server) TSIGKeys() *TSIGKeyStore
func (s *Server) DNSSECKeys() *DNSSECKeyStore
```
設定された鍵ストアを返します（未設定なら nil）。

---

## 設定

### Config

```go
type Config struct {
	Listeners          []ListenConfig        // 待受アドレス/transport。空なら DefaultListeners()
	UDP                UDPConfig             // UDP ソケット戦略
	MaxTCPConns        int                   // TCP 同時接続上限。0 で DefaultMaxTCPConns
	TCPIdleTimeout     time.Duration         // TCP アイドル上限。0 で DefaultTCPIdleTimeout
	DefaultEDNSUDPSize uint16                // OPT なし時の UDP 応答上限。0 で DefaultEDNSUDPSize
	TSIGKeys           *TSIGKeyStore         // TSIG 鍵。nil で TSIG 不使用
	DNSSECKeys         *DNSSECKeyStore       // DNSSEC 鍵。nil で未ロード
	AXFR               AXFRPolicy            // AXFR アクセス制御。ゼロ値は全拒否
	DefaultResponses   DefaultResponseConfig // 既定エラー応答の上書き
	Log                LogConfig             // ログ設定
	Metrics            MetricsConfig         // 統計と Prometheus
	QueryLog           *QueryLogConfig       // 非 nil でクエリ/応答ログを有効化
	DisableSignals     bool                  // true で SIGTERM/SIGINT ハンドラを無効化
}
```

`Server` の設定。ゼロ値でも使えます（既定リスナ `0.0.0.0:53`・`[::]:53` の UDP/TCP、AXFR 全拒否、stderr に Info レベルのログ）。設定はすべてプログラム内で行います（設定ファイルは対象外）。

> `HandleSignals` は既定で有効です。無効化するには `DisableSignals = true` にします。

### ListenConfig

```go
type ListenConfig struct {
	Transport Transport
	AddrPort  netip.AddrPort
}
```

待ち受ける 1 つのアドレス/ポート/transport。

```go
func DefaultListeners() []ListenConfig
```
既定のリスナ集合（`0.0.0.0:53` と `[::]:53` の UDP/TCP）を返します。

### UDPConfig

```go
type UDPConfig struct {
	DisableReusePort bool // true で SO_REUSEPORT を使わず単一ソケットに固定
	Sockets          int  // SO_REUSEPORT ソケット数。0 で GOMAXPROCS(0)。未使用時は無視
}
```

UDP ソケット戦略。既定ではプラットフォーム対応時に `SO_REUSEPORT` を使い、非対応環境では単一ソケットにフォールバックします。

### DefaultResponseConfig

```go
type DefaultResponseConfig struct {
	DisableFormErr  bool // 解析不能クエリへの FORMERR をやめる
	DisableNotImp   bool // 未対応 OPCODE への NOTIMP をやめる
	DisableServFail bool // ハンドラエラーへの SERVFAIL をやめる
	DisableBadVers  bool // 未対応 EDNS バージョンへの BADVERS をやめる
}
```

各フィールドを設定すると、その条件でフレームワークは何も送らなくなります。

### LogConfig

```go
type LogConfig struct {
	Output         LogOutput      // 出力先
	Level          slog.Level     // レベル
	Format         LogFormat      // エンコード
	SyslogTag      string         // LogSyslog 時のタグ。空で "dfw"
	SyslogFacility SyslogFacility // LogSyslog 時のファシリティ。ゼロで LOG_DAEMON
}
```

フレームワークログの設定（`log/slog` を使用）。

### MetricsConfig

```go
type MetricsConfig struct {
	Listeners      []netip.AddrPort         // Prometheus エンドポイント。nil で 127.0.0.1:9153 と [::1]:9153。非 nil 空で HTTP 無効
	Path           string                   // メトリクスの HTTP パス。空で "/metrics"
	AllowFrom      []netip.Prefix           // スクレイプ許可アドレス。nil でループバックのみ
	Namespace      string                   // フレームワーク自身のメトリクス名プレフィックス。空で DefaultMetricsNamespace
	Collectors     []prometheus.Collector   // 利用者が追加する独自メトリクス。同じエンドポイントで公開
	LogInterval    time.Duration            // 統計ログ間隔。0 で DefaultStatsLogInterval。負で無効
	ResetPeakOnLog bool                     // ログ毎に TCP ピーク接続ゲージをリセット。既定 false
}
```

#### 独自メトリクスの追加（Collectors）

`Collectors` に自前の [`prometheus.Collector`](https://pkg.go.dev/github.com/prometheus/client_golang/prometheus#Collector)（`CounterVec`・`Gauge`・`Histogram` など）を渡すと、フレームワーク標準のメトリクスと同じ `/metrics` エンドポイントで一緒に公開されます。ゾーンごとのクエリ数のようなアプリ固有の統計を足すための拡張点です。

- メトリクスは利用者が所有します。`Collectors` に列挙し、参照を保持して、ハンドラ内で更新します。
- 名前は `Namespace`（既定 `dfw`）と衝突しない独自のものにしてください。衝突や重複登録、`nil` 要素があると `Start` がエラーを返します。
- 定期ログ出力（`LogInterval`）に含まれるのはフレームワーク標準の項目のみです。独自メトリクスは `/metrics` で参照します。

```go
zoneQueries := prometheus.NewCounterVec(
	prometheus.CounterOpts{Namespace: "myapp", Name: "zone_queries_total", Help: "Queries per zone."},
	[]string{"zone"},
)
cfg := dfw.Config{
	Metrics: dfw.MetricsConfig{Collectors: []prometheus.Collector{zoneQueries}},
}
// ハンドラ内で: zoneQueries.WithLabelValues(zone).Inc()
```

動く例は [`examples/custom-metrics`](../examples/custom-metrics) を参照。

### QueryLogConfig

```go
type QueryLogConfig struct {
	Writer  io.Writer       // 出力先。必須
	Format  QueryLogFormat  // 行エンコード
	Queries bool            // 受信クエリを記録
	Replies bool            // 送信応答を記録
}
```

出力は直列化されるため `Writer` は並行安全でなくてよい。

### AXFRPolicy

```go
type AXFRPolicy struct {
	AllowFrom     []netip.Prefix // 転送を許可するクライアント範囲
	RequireTSIG   bool           // 検証済み TSIG 署名を要求
	AllowTSIGKeys []string       // 許可する TSIG 鍵名。非空なら RequireTSIG を含意
}
```

AXFR のアクセス制御。**ゼロ値は全拒否（default-deny）**。設定したすべてのチェックを通過した場合のみ許可されます。IP も TSIG も未設定なら全拒否です。

---

## ハンドラと入出力

### Handler

```go
type Handler interface {
	ServeDNS(w ResponseWriter, r *Request) error
}
```

DNS クエリに応答します。解析できた全クエリに対して `ServeDNS` が呼ばれます。応答を書かずに非 nil のエラーを返すと既定応答（既定 SERVFAIL）が送られ、応答済みで返したエラーはログされるだけです。

### HandlerFunc

```go
type HandlerFunc func(w ResponseWriter, r *Request) error
func (f HandlerFunc) ServeDNS(w ResponseWriter, r *Request) error
```

関数を `Handler` に適合させるアダプタ。

### Request

```go
type Request struct {
	Message    *dnsmsg.Message   // 解析済みクエリ
	Raw        dnsmsg.WireFormat // 受信した生バイト列（TSIG 検証の入力・ログ用）
	Transport  Transport         // 到着 transport（UDP/TCP）
	LocalAddr  netip.AddrPort    // 受信アドレス（応答の送信元）。ワイルドカード待受でも実アドレス
	RemoteAddr netip.AddrPort    // クライアントアドレス（応答の宛先）
	TSIG       *TSIGResult       // TSIG 検証結果。署名なしなら nil
	EDNS       *EDNSInfo         // EDNS(0) 情報。OPT なしなら nil
}
```

解析済みクエリと付随情報。`ServeDNS` が返った後に保持・変更してはいけません。

### ResponseWriter

```go
type ResponseWriter interface {
	Reply(m *dnsmsg.Message, opts ...ReplyOption) error
	ReplyRaw(b []byte) error
	ReplyRawTCP(length uint16, b []byte) error
	Delay(d time.Duration)
	Drop()
	Request() *Request
}
```

ハンドラが応答を送る手段。1 クエリにつき終端動作（`Reply` / `ReplyRaw` / `Drop`）を 1 つ行います。何もせず nil を返すとフレームワークが既定応答を送ります。

- `Reply` — セクション数設定・EDNS サイズ制限（TC/切り詰め）・（署名済みなら）TSIG 署名を行って送信。TCP では複数回呼ぶとストリーム（AXFR 用）、UDP では最初の 1 回のみ。
- `ReplyRaw` — 検証・加工なしで送出。TCP は長さプレフィックス後の本体を渡す。
- `ReplyRawTCP` — TCP で指定 2 オクテット長 + `b` を送出（長さは `len(b)` と食い違ってよい）。UDP では `ReplyRaw` 相当。
- `Delay` — 次の送信を遅延。
- `Drop` — 無応答。

### ReplyOption

```go
type ReplyOption func(*replyOptions)

func WithoutCountFixup() ReplyOption // セクション数の自動設定を抑止
func WithoutEDNS() ReplyOption       // サイズ制限・TC・切り詰めを抑止
func WithoutTSIG() ReplyOption       // 署名済みリクエストへの TSIG 署名を抑止
func WithoutNormalize() ReplyOption  // 上記すべて（数補正・EDNS・TSIG）を抑止
```

`Reply` 1 回分だけ正規化を部分的に無効化します（異常応答の生成用）。

### EDNSInfo

```go
type EDNSInfo struct {
	UDPPayloadSize uint16             // 要求側の UDP ペイロードサイズ（OPT の CLASS）
	Version        uint8              // EDNS バージョン。0 以外は未対応で既定 BADVERS
	DO             bool               // DNSSEC OK ビット
	Options        []dnsmsg.EDNSOption // NSID, COOKIE などの EDNS オプション
}
```

クエリの OPT レコードから解析した EDNS(0) 情報。

### TSIGResult

```go
type TSIGResult struct {
	KeyName   string // リクエストの TSIG 鍵名
	Algorithm string // TSIG アルゴリズム名
	Verified  bool   // 既知の鍵で検証成功なら true
	Error     uint16 // 検証失敗時の TSIG エラーコード（成功時は TSIGErrorNoError）
	/* 非公開フィールド */
}
```

クエリの TSIG 検証結果。`Error` は `dnsmsg.TSIGErrorBadKey` / `BadSig` / `BadTime` など。

---

## 鍵ストア

### TSIGKeyStore

```go
type TSIGKeyStore struct { /* 非公開 */ }

func NewTSIGKeyStore() *TSIGKeyStore
func (s *TSIGKeyStore) Add(key dnsmsg.TSIGKey)
func (s *TSIGKeyStore) AddFromString(name, algorithm, secret string) error
```

サーバが知る TSIG 鍵集合（鍵名で管理、大文字小文字無視）。並行安全です。`AddFromString` は鍵名・アルゴリズム名・base64 シークレットから登録します。

### DNSSECKeyStore

```go
type DNSSECKeyStore struct { /* 非公開 */ }

func NewDNSSECKeyStore() *DNSSECKeyStore

func (s *DNSSECKeyStore) AddKey(key *dnsmsg.DNSSECKey)
func (s *DNSSECKeyStore) AddKeyFiles(keyFile, privateFile string) (*dnsmsg.DNSSECKey, error)
func (s *DNSSECKeyStore) AddKeyPair(baseName string) (*dnsmsg.DNSSECKey, error)

func (s *DNSSECKeyStore) Keys() []*dnsmsg.DNSSECKey
func (s *DNSSECKeyStore) KSKs() []*dnsmsg.DNSSECKey   // flags 257（KSK・CSK）
func (s *DNSSECKeyStore) ZSKs() []*dnsmsg.DNSSECKey   // flags 256（ZSK）

func (s *DNSSECKeyStore) SignRRSet(rs *dnsmsg.RRSet, key *dnsmsg.DNSSECKey) (*dnsmsg.RecordRRSIG, error)
func (s *DNSSECKeyStore) SignRRSetValidity(rs *dnsmsg.RRSet, key *dnsmsg.DNSSECKey, inception, expiration time.Time) (*dnsmsg.RecordRRSIG, error)
func (s *DNSSECKeyStore) SignZone(z dnsmsg.Zone, key *dnsmsg.DNSSECKey) ([]dnsmsg.ResourceRecord, error)
func (s *DNSSECKeyStore) SignZoneNSEC3(z dnsmsg.Zone, key *dnsmsg.DNSSECKey, params NSEC3Params) ([]dnsmsg.ResourceRecord, error)
```

DNSSEC 署名補助の鍵を保持します。並行安全です。

- `AddKey` — メモリ上で作った鍵（実行時生成など）を登録。アルゴリズムに必要な秘密鍵素材を含む必要があります。
- `AddKeyFiles` — `.key` と `.private` のパスを明示して読み込み。
- `AddKeyPair` — `dnssec-keygen` のベース名（例 `Kexample.com.+013+12345`）で読み込み。
- `SignRRSet` — 既定の有効期間（now-1h .. now+30d）でオンライン署名。応答生成中に呼べます。
- `SignRRSetValidity` — 有効期間を明示して署名。
- `SignZone` / `SignZoneNSEC3` — ゾーン全 RRset を NSEC / NSEC3 付きで署名し、追加すべきレコード（RRSIG と NSEC/NSEC3）を返します。

### NSEC3Params

```go
type NSEC3Params struct {
	Hash       uint8  // NSEC3 ハッシュ。0 で 1（SHA-1、現状唯一の定義値）
	Iterations uint16 // 追加反復回数。既定 0（RFC 9276）
	Salt       []byte // ソルト。既定 空（RFC 9276）
	OptOut     bool   // opt-out フラグ。既定 false
}
```

NSEC3 応答生成・ゾーン署名のパラメータ。ゼロ値は RFC 9276 推奨（SHA-1・反復 0・ソルト空・opt-out なし）です。

---

## ゾーン

### ZoneSet

```go
type ZoneSet struct { /* ... */ }

func NewZoneSet() *ZoneSet
func (s *ZoneSet) Add(z dnsmsg.Zone)
func (s *ZoneSet) LoadReader(r io.Reader, origin string, defaultTTL uint32) (dnsmsg.Zone, error)
func (s *ZoneSet) LoadFile(path, origin string, defaultTTL uint32) (dnsmsg.Zone, error)
func (s *ZoneSet) Find(name dnsmsg.DomainName) (dnsmsg.Zone, bool)
func (s *ZoneSet) Zone(origin dnsmsg.DomainName) (dnsmsg.Zone, bool)
func (s *ZoneSet) Zones() []dnsmsg.Zone
func (s *ZoneSet) Len() int
```

origin で検索する権威ゾーンの集合。マスターファイルのパースは dnsmsg（`ParseZone` / `ReadZoneFile`）に委譲する薄い便利層で、応答生成・署名・委任は行わない。

- `Add` … 既存の `dnsmsg.Zone` を追加。同一 origin は置き換え（大小文字無視）。ゼロ値の `ZoneSet` でも使用可。
- `LoadReader` / `LoadFile` … マスターファイルを読み込んで追加し、パース結果を返す。`origin`／`defaultTTL` はファイル内に `$ORIGIN`／`$TTL` が無い場合の既定。失敗時はセットに追加しない。
- `Find` … name の祖先で最長 origin のゾーン（委任点では子が勝つ）。権威外なら `ok=false`。
- `Zone` … origin 完全一致。`Zones` / `Len` … 全件列挙と件数。

読み込み完了後は読み取り専用で使う前提（並行読み取りは安全、並行変更は非対応）。`$INCLUDE`／`$GENERATE` は未対応。

使用例: `examples/loadzone`（未署名ゾーンのロードと配信）、`examples/loadzone-signed`（`dnssec-signzone` で署名済みのゾーンをそのままロードし、RRSIG・NSEC を含めて配信。`delv` で完全検証済み）。使い方の解説は[使用方法ガイド](guide.md#ゾーンファイルの読み込みzoneset)参照。

---

## 列挙型

### Transport

```go
type Transport int
const (
	UDP Transport = iota
	TCP
)
func (t Transport) String() string // "udp" または "tcp"
```

クエリの到着/送信 transport。DFW は UDP と TCP のみ対応（RFC 1035）。DoT/DoH/DoQ は対象外。

### LogOutput

```go
type LogOutput int
const (
	LogStderr LogOutput = iota // 標準エラー（既定）
	LogStdout                  // 標準出力
	LogSyslog                  // システムログ
)
```

### LogFormat

```go
type LogFormat int
const (
	LogText LogFormat = iota // slog テキストハンドラ（既定）
	LogJSON                  // slog JSON ハンドラ
)
```

### SyslogFacility

```go
type SyslogFacility int
const (
	SyslogDaemon SyslogFacility = iota // LOG_DAEMON（既定）
	SyslogUser                         // LOG_USER
	SyslogLocal0
	SyslogLocal1
	SyslogLocal2
	SyslogLocal3
	SyslogLocal4
	SyslogLocal5
	SyslogLocal6
	SyslogLocal7
)
```

`LogSyslog` 出力時の syslog ファシリティ。

### QueryLogFormat

```go
type QueryLogFormat int
const (
	QueryLogJSON QueryLogFormat = iota // dnsmsg の JSON、1 メッセージ 1 行
	QueryLogBase64                     // ワイヤ形式の base64、1 メッセージ 1 行
)
```

---

## コールバック

### NotifyCallback

```go
type NotifyCallback func(reply *dnsmsg.Message, raw []byte, err error)
```

NOTIFY の応答、またはタイムアウトなどのエラー（この場合 `reply` は nil）で呼ばれます。タイムアウトは `reply == nil` かつ `err` がタイムアウトであることで区別できます。

`raw` は応答のワイヤ列です。これを `dnsmsg.VerifyTSIG`（`RequestMAC` に送信した要求の MAC を渡す）に渡すことで、応答に付与された TSIG を検証できます。`raw` はバイト列を受信した場合は常に設定され、それをパースして `reply` を得るのに失敗した場合も設定されます。応答が届かなかった場合（タイムアウトなど）のみ nil です。

---

関連ドキュメント: [Getting Started](getting-started.md) / [使用方法ガイド](guide.md) / [公開 API 設計](api-design.md)
