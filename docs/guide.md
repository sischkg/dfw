# 使用方法ガイド

DFW の機能を用途別に解説します。はじめての方は先に [Getting Started](getting-started.md) を、型・関数の網羅的な仕様は [API リファレンス](api-reference.md) を参照してください。

- [全体像](#全体像)
- [サーバのライフサイクル](#サーバのライフサイクル)
- [ハンドラとリクエスト](#ハンドラとリクエスト)
- [応答の送り方（ResponseWriter）](#応答の送り方responsewriter)
- [待受の設定（UDP / TCP）](#待受の設定udp--tcp)
- [EDNS(0)](#edns0)
- [TSIG](#tsig)
- [DNSSEC 署名](#dnssec-署名)
- [NSEC / NSEC3 による不在証明](#nsec--nsec3-による不在証明)
- [AXFR（ゾーン転送）](#axfrゾーン転送)
- [NOTIFY](#notify)
- [ログ](#ログ)
- [統計と Prometheus](#統計と-prometheus)
- [クエリログ](#クエリログ)
- [既定の応答を上書きする](#既定の応答を上書きする)
- [異常応答の生成（リゾルバ検証用）](#異常応答の生成リゾルバ検証用)

## 全体像

```
                ┌─────────────── dfw.Server ───────────────┐
  クエリ ──────▶│ 待受(UDP/TCP) → 解析 → TSIG検証 → EDNS解析 │
                │                      │                     │
                │                      ▼                     │
                │             Handler.ServeDNS(w, r) ← 利用者が書く
                │                      │                     │
                │   EDNSサイズ処理/切り詰め ← w.Reply(resp)   │
  応答 ◀────────│   TSIG署名 / 既定応答(FORMERR等)           │
                └───────────────────────────────────────────┘
```

フレームワークが担うのは「ネットワーク層とプロトコル処理」、利用者が担うのは「どう応答するか」です。DNS メッセージの構築・解析は dnsmsg を使います。

## サーバのライフサイクル

```go
srv, err := dfw.New(cfg, handler) // ソケットは開かない。handler は非 nil 必須
err = srv.Start()                 // 全リスナを開いて配信開始。開けたら即 return
// ... サーバは別 goroutine で配信を継続 ...
err = srv.Shutdown(ctx)           // graceful shutdown（ctx で待ち時間を制限）
```

- `Start` は全リスナを開いてから返ります。1 つでも開けなければ、開いた分を閉じてエラーを返します。
- `HandleSignals` は既定で有効で、SIGTERM / SIGINT を受けると自動で graceful shutdown します。自前で制御するなら `Config.DisableSignals = true` にします。
- 署名ハンドリングに任せる場合は `<-srv.Done()` で停止までブロックできます。
- `srv.Addrs()` は実際に待ち受けているアドレスを返します。ポート 0（エフェメラルポート）を指定したときに実ポートを知るのに便利です。

```go
// 自前でシグナルを扱う例
cfg.DisableSignals = true
srv, _ := dfw.New(cfg, handler)
srv.Start()

ch := make(chan os.Signal, 1)
signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
<-ch

ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()
srv.Shutdown(ctx)
```

## ハンドラとリクエスト

ハンドラは次のインタフェースです。関数をそのまま使うなら `dfw.HandlerFunc` でラップします。

```go
type Handler interface {
	ServeDNS(w ResponseWriter, r *Request) error
}
```

`*Request` から読める主な情報:

| フィールド | 内容 |
|-----------|------|
| `Message` | 解析済みクエリ（`*dnsmsg.Message`）。通常は ID と Question をコピーして応答を作る |
| `Raw` | 受信した生のワイヤ形式バイト列。TSIG 検証の入力であり、クエリログにも使える |
| `Transport` | `dfw.UDP` / `dfw.TCP` |
| `LocalAddr` | 受信した側（応答の送信元）アドレス。ワイルドカード待受でも実際の宛先が入る（後述） |
| `RemoteAddr` | クライアント（応答の宛先）アドレス |
| `EDNS` | OPT レコードがあれば `*EDNSInfo`、なければ `nil` |
| `TSIG` | TSIG 署名があれば検証結果 `*TSIGResult`、なければ `nil` |

`Request` は `ServeDNS` が返った後に保持・変更してはいけません。

ハンドラが返すエラーの扱い:

- 応答を書かずに **非 nil** のエラーを返す → フレームワークが既定の応答（既定では SERVFAIL）を送ります。
- すでに応答を書いた後にエラーを返す → ログに記録されますが、送った内容は変わりません。
- 何もせず `nil` を返す → 既定では SERVFAIL（`DefaultResponseConfig` で変更可）。

ハンドラ内の `panic` はフレームワークが捕捉してエラーに変換するため、1 クエリの失敗でサーバは落ちません。

## 応答の送り方（ResponseWriter）

1 クエリにつき終端動作（`Reply` / `ReplyRaw` / `ReplyRawTCP` / `Drop`）を 1 つ行います。`Delay` は終端動作の前に設定できます。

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

- **`Reply(m)`** — 通常経路。セクション数の自動設定、EDNS(0) のサイズ制限（必要なら TC ビット付与と切り詰め）、リクエストが署名済みなら TSIG 署名を行ってから送ります。TCP では `Reply` を複数回呼ぶと複数メッセージをストリームできます（AXFR 用）。UDP では最初の 1 回だけ送られます。
- **`ReplyRaw(b)`** — `b` を一切の検証・加工なしに送ります。TCP では 2 オクテットの長さプレフィックスの後ろの本体を渡します。
- **`ReplyRawTCP(length, b)`** — TCP で、指定した 2 オクテット長プレフィックス＋`b` を送ります。`length` は `len(b)` と食い違っていても構いません（異常応答の検証用）。UDP では `ReplyRaw(b)` と同じ扱いです。
- **`Delay(d)`** — 次の送信を `d` 遅らせます。
- **`Drop()`** — 何も返しません。

`Reply` の正規化は `ReplyOption` で部分的に無効化できます（異常応答の生成に使用）。

| オプション | 無効化する処理 |
|-----------|---------------|
| `WithoutCountFixup()` | セクション数の自動設定（ヘッダの値をそのまま書く） |
| `WithoutEDNS()` | サイズ制限チェック・TC ビット・切り詰め |
| `WithoutTSIG()` | 署名済みリクエストに対する TSIG 署名 |
| `WithoutNormalize()` | 上記すべて（数補正・EDNS・TSIG を行わずワイヤ化） |

## 待受の設定（UDP / TCP）

`Config.Listeners` に待受アドレスと transport を並べます。空なら `DefaultListeners()`（`0.0.0.0:53` と `[::]:53` の UDP/TCP）が使われます。

```go
cfg := dfw.Config{
	Listeners: []dfw.ListenConfig{
		{Transport: dfw.UDP, AddrPort: netip.MustParseAddrPort("0.0.0.0:53")},
		{Transport: dfw.TCP, AddrPort: netip.MustParseAddrPort("0.0.0.0:53")},
	},
}
```

### ワイルドカード待受での送信元アドレス

`0.0.0.0` / `::` で待ち受けても、UDP 応答は **クエリが実際に届いた宛先アドレス** から返します（`IP_PKTINFO` / `IPV6_RECVPKTINFO` を使用）。ハンドラでは `r.LocalAddr` にその実アドレスが入ります。マルチホーム環境でも応答の送信元が非対称になりません。

### UDP ソケット戦略

`Config.UDP`（`UDPConfig`）で調整します。既定ではプラットフォームが対応していれば `SO_REUSEPORT` で複数ソケットを張り、スループットを上げます。

```go
cfg.UDP = dfw.UDPConfig{
	DisableReusePort: false, // true で単一ソケットに固定
	Sockets:          0,     // 0 は GOMAXPROCS(0)。SO_REUSEPORT 未使用時は無視
}
```

### TCP

- `MaxTCPConns` — 同時接続数の上限（0 なら `DefaultMaxTCPConns` = 20）。
- `TCPIdleTimeout` — クエリ読み取り・応答書き込みのアイドル上限（0 なら `DefaultTCPIdleTimeout` = 1 秒）。
- DFW の TCP は 1 接続あたり 1 クエリ処理が基本モデルです（応答後にクローズ。AXFR はストリーム）。

## EDNS(0)

クエリに OPT レコードがあると `r.EDNS` に解析結果が入ります。

```go
if r.EDNS != nil {
	size := r.EDNS.UDPPayloadSize // 要求側の最大 UDP ペイロードサイズ
	do := r.EDNS.DO               // DNSSEC OK ビット
	for _, opt := range r.EDNS.Options { // NSID, COOKIE など
		_ = opt
	}
}
```

- 応答に OPT を付けるかは利用者の判断です（dnsmsg の API で付与します）。
- UDP でのサイズ超過時の TC ビット付与と切り詰めは `Reply` が自動で行います。OPT がないクエリには `Config.DefaultEDNSUDPSize`（0 なら 1232）を上限に使います。
- `EDNSInfo.Version` が 0 以外（未対応バージョン）のとき、既定ではフレームワークが BADVERS を返します（`DefaultResponseConfig.DisableBadVers` で無効化可）。
- DO ビットが立っていても、DNSSEC レコードを含めるかどうかはハンドラが決めます。

## TSIG

鍵を `TSIGKeyStore` に登録して `Config.TSIGKeys` に渡すと、フレームワークがクエリの TSIG を自動検証し、結果を `r.TSIG` に入れます。**署名済みクエリへの応答は自動で同じ鍵で署名されます**（`WithoutTSIG()` で抑止可能）。

```go
keys := dfw.NewTSIGKeyStore()
keys.AddFromString("key.example.com.", "hmac-sha256", "<base64-secret>")
cfg.TSIGKeys = keys
```

ハンドラ側で検証結果を参照する例:

```go
func serve(w dfw.ResponseWriter, r *dfw.Request) error {
	if r.TSIG != nil && !r.TSIG.Verified {
		// 未検証。フレームワークは NOTAUTH を返すため、ここに来る前に処理される。
	}
	// ...
}
```

- TSIG 付きだが検証に失敗したクエリには、フレームワークが自動で NOTAUTH（TSIG エラーコード付き）を返します。ハンドラは呼ばれません。
- `TSIGResult.Error` は失敗時の TSIG エラーコード（`dnsmsg.TSIGErrorBadKey` / `BadSig` / `BadTime` など）です。

## ゾーンファイルの読み込み（ZoneSet）

RFC 1035 のマスターファイル（BIND / NSD 共通構文のゾーンファイル）を読み込むための薄い便利層です。パース自体は dnsmsg の `ParseZone` / `ReadZoneFile` に委譲し、DFW 側は **複数ゾーンを origin で検索する表**（`ZoneSet`）と、クエリ名に対する**最長一致**の選択を提供します。

`ZoneSet` は応答の組み立て・署名・委任は行いません。保持するのは `dnsmsg.Zone` の集合だけで、ハンドラがそこから応答を作ります。

```go
zones := dfw.NewZoneSet()

// ファイルから読み込む（origin と、ファイルに $TTL が無い場合の既定 TTL を渡す）
if _, err := zones.LoadFile("example.com.zone", "example.com.", 3600); err != nil {
    log.Fatal(err)
}
// io.Reader からも読める
_, err := zones.LoadReader(r, "sub.example.com.", 300)

// すでにある dnsmsg.Zone をそのまま載せる（プログラムで組み立てた／署名済みなど）
zones.Add(builtZone)
```

ファイル先頭の `$ORIGIN` / `$TTL` があればそれが優先され、無ければ引数の `origin` / `defaultTTL` が既定になります。同じ origin を再度読み込むと置き換わります（大小文字無視）。

ハンドラからは `Find` で権威ゾーンを最長一致で引きます:

```go
func (h *myHandler) ServeDNS(w dfw.ResponseWriter, r *dfw.Request) error {
    resp := &dnsmsg.Message{
        ID: r.Message.ID, QR: dnsmsg.QRResponse, RD: r.Message.RD,
        QDCOUNT:         uint16(len(r.Message.QuestionSection)),
        QuestionSection: r.Message.QuestionSection,
    }
    if len(r.Message.QuestionSection) == 0 {
        resp.RCODE = dnsmsg.RCodeRefused
        return w.Reply(resp)
    }
    q := r.Message.QuestionSection[0]
    z, ok := h.zones.Find(q.QName) // 子ゾーンがあれば親より子が選ばれる
    if !ok {
        resp.RCODE = dnsmsg.RCodeRefused // 権威外
        return w.Reply(resp)
    }
    if rrset, ok := z.FindRRSet(q.QName, q.Type); ok {
        // ... rrset.RData から応答（Answer セクション）を組み立てる
        _ = rrset
    }
    return w.Reply(resp)
}
```

`examples/internal/authzone` の `selectZone` はこの `Find` と同じ最長一致ロジックで、`ZoneSet` に置き換えられます。

- `Find(name)` … name の祖先で最も長い origin を持つゾーンを返す（委任点では子ゾーンが勝つ）。
- `Zone(origin)` … origin が完全一致するゾーン。
- `Zones()` / `Len()` … 全ゾーン列挙と件数。

> **制限**（dnsmsg 側）: `$INCLUDE` と `$GENERATE` は未対応（エラー）。RDATA 内のドメイン名は絶対名として扱われるため末尾ドットを付けてください。詳細は dnsmsg `ParseZone` のドキュメントを参照。
>
> `ZoneSet` は読み込み完了後に読み取り専用で使う前提です。起動時に全ゾーンを読み込み、以降はハンドラから `Find` などで参照してください（並行読み取りは安全、並行変更は非対応）。

動作例:

- `examples/loadzone/` — 未署名ゾーンファイルを読み込み、肯定応答・CNAME 追跡・委譲 referral・NODATA/NXDOMAIN（SOA 付き）を返す。
- `examples/loadzone-signed/` — `dnssec-keygen`/`dnssec-signzone` で**オフライン署名済み**のゾーンファイル（DNSKEY・RRSIG・NSEC 入り）をそのまま読み込み、実行時は無署名で配信する。肯定応答に RRSIG を添付し、NSEC による不在証明（NODATA/NXDOMAIN）を組み立てる。`delv` で肯定応答・DNSKEY が `; fully validated`、NODATA/NXDOMAIN が `; negative response, fully validated` を確認済み。鍵生成・署名・再生成の手順は同ディレクトリの `README.md` を参照。

## DNSSEC 署名

鍵を `DNSSECKeyStore` に登録して `Config.DNSSECKeys` に渡します。`dnssec-keygen` で作った鍵ファイルを読み込むほか、実行時に生成した鍵をそのまま登録できます。

```go
store := dfw.NewDNSSECKeyStore()

// 1) dnssec-keygen の鍵ペアをベース名で読み込む（.key と .private が隣にある）
key, err := store.AddKeyPair("Kexample.com.+015+12345")

// 2) ファイルパスを明示して読み込む
key, err = store.AddKeyFiles("example.com.key", "example.com.private")

// 3) 実行時に生成した鍵（秘密鍵素材を含む dnsmsg.DNSSECKey）を登録
store.AddKey(generatedKey)

cfg.DNSSECKeys = store
```

鍵の種別は SEP ビット（flags）で区別されます。`store.KSKs()` は flags 257（KSK・CSK）、`store.ZSKs()` は flags 256（ZSK）、`store.Keys()` は全件を返します。

### オンライン署名

ロードバランスなどで動的生成した RRset も、応答を作りながら署名できます。

```go
rrsig, err := store.SignRRSet(rrset, key) // 既定の有効期間 now-1h .. now+30d
// 有効期間を明示する場合
rrsig, err = store.SignRRSetValidity(rrset, key, inception, expiration)
```

有効期間の既定値は `DefaultRRSIGInceptionSkew`（1 時間）と `DefaultRRSIGValidity`（30 日）です。

### ゾーン全体の署名

```go
// NSEC で署名（RRSIG と NSEC を返す）
recs, err := store.SignZone(zone, key)

// NSEC3 で署名（NSEC3 パラメータを指定）
recs, err := store.SignZoneNSEC3(zone, key, dfw.NSEC3Params{}) // ゼロ値 = RFC 9276 推奨
```

`NSEC3Params` のゼロ値は RFC 9276 推奨設定（SHA-1、反復 0 回、ソルト空、opt-out なし）です。

完全な動作例はリポジトリの `examples/dnssec-nsec/`（NSEC）と `examples/dnssec-nsec3/`（NSEC3）にあります。いずれも起動時に Ed25519 鍵を生成し、ゾーンを署名して RRSIG 付きで応答します。`delv` による検証も確認済みです。

## NSEC / NSEC3 による不在証明

NODATA / NXDOMAIN の不在証明（negative response）の組み立て方は、`examples/internal/authzone/` に実装例があります。要点:

- **NODATA**: クエリ名に一致する NSEC / NSEC3 を権威セクションに入れ、型ビットマップでその型の不在を示します。
- **NXDOMAIN（NSEC）**: 対象名を挟む NSEC（cover）と、ワイルドカード不在を示す NSEC を入れます。
- **NXDOMAIN（NSEC3）**: RFC 5155 §7.2 のクロージャ証明 — closest encloser に一致する NSEC3、next closer name を網羅する NSEC3、ワイルドカードを網羅する NSEC3 の 3 点（重複は集約）。

`examples/dnssec-nsec` / `examples/dnssec-nsec3` は、起動時にオンライン署名して不在証明を組み立てる例です。NXDOMAIN・NODATA ともに `delv` で `; negative response, fully validated` を確認済みです。

一方 `examples/loadzone-signed` は、**オフライン署名済みゾーンに含まれる NSEC/RRSIG をそのまま使って**不在証明を返す例です（実行時に署名しない）。読み込んだ NSEC レコードに `dnsmsg.RecordNSEC.Covers`、closest encloser の算出に `DomainName.ParentDomainNames`、ワイルドカード名に `DomainName.WildcardName` を使い、NODATA/NXDOMAIN を組み立てます。こちらも `delv` で完全検証済みです。

## AXFR（ゾーン転送）

アクセス制御は `Config.AXFR`（`AXFRPolicy`）で設定します。**ゼロ値はすべて拒否（default-deny）** です。許可されたときだけハンドラが呼ばれ、ハンドラは `Reply` を複数回呼んでレコードをストリームします。

```go
cfg.AXFR = dfw.AXFRPolicy{
	AllowFrom:     []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	RequireTSIG:   true,
	AllowTSIGKeys: []string{"xfr.example.com."}, // 非空なら RequireTSIG を含意
}
```

許可されるのは設定したすべてのチェックを通過した場合だけです。IP も TSIG も設定していなければ全拒否です。AXFR のクエリ（QTYPE=252）はフレームワークがポリシーで判定し、拒否時は自動で REFUSED を返します。

```go
func serve(w dfw.ResponseWriter, r *dfw.Request) error {
	q := r.Message.QuestionSection[0]
	if q.Type == 252 /* AXFR */ {
		// ここに来た時点でポリシーは通過済み。SOA → レコード群 → 末尾 SOA をストリーム。
		w.Reply(firstMsgWithSOA)
		w.Reply(recordsMsg)
		w.Reply(lastMsgWithSOA)
		return nil
	}
	// 通常応答 ...
}
```

## NOTIFY

`Server.SendNotify` で明示的に NOTIFY を送れます（フレームワークが自発的に送ることはありません）。opcode と query ビット、セクション数はフレームワークが設定します。

```go
cb := func(reply *dnsmsg.Message, raw []byte, err error) {
	if err != nil {
		// タイムアウトなど（reply は nil）
		return
	}
	// reply を処理。TSIG 署名した NOTIFY を送った場合は、raw と送信時の
	// 要求 MAC を dnsmsg.VerifyTSIG に渡して応答の TSIG を検証できます。
}
err := srv.SendNotify(dst, dfw.UDP, msg, 3*time.Second, cb)
```

- `cb` が `nil` なら応答を待ちません。
- `cb` が非 nil なら `timeout` まで応答を待って呼び出します。タイムアウト時は `reply == nil` かつ `err` がタイムアウトエラーです。
- `raw` は応答のワイヤ列で、`dnsmsg.VerifyTSIG(raw, key, &dnsmsg.TSIGVerifyOptions{RequestMAC: 送信時MAC})` に渡せば応答 TSIG を検証できます。
- `SendNotify` はリクエスト送信後に返り、応答は非同期に `cb` へ渡されます。

### TSIG 署名した NOTIFY を送る

`SendNotify` は opcode と query ビット、セクション数を設定してからワイヤ化します。TSIG はヘッダも含めて署名するため、**署名時のバイト列と送出時のバイト列が一致している必要があります**。したがって `OPCODE`／`QR` を設定してから `SignTSIG` を呼び、TSIG レコードを追加セクションに付けて `ARCOUNT` を増やしたうえで `SendNotify` に渡します。応答の TSIG を検証するには、送信した要求の MAC を控えておきます。

```go
var msg dnsmsg.Message
msg.ID = 0x9999
// SendNotify が送出するヘッダと一致させるため、署名前に設定する。
msg.OPCODE = dnsmsg.OpcodeNotify
msg.QR = dnsmsg.QRQuery
if err := msg.SetQuery("example.com.", dnsmsg.CLASS_IN, dnsmsg.TYPE_SOA); err != nil {
	return err
}
msg.QDCOUNT = 1

rr, err := msg.SignTSIG(key, nil) // key は dnsmsg.TSIGKey
if err != nil {
	return err
}
msg.AdditionalSection = append(msg.AdditionalSection, rr)
msg.ARCOUNT++
reqMAC := rr.RData.(dnsmsg.RecordTSIG).MAC // 応答 TSIG の検証に使う

cb := func(reply *dnsmsg.Message, raw []byte, err error) {
	if err != nil {
		return
	}
	if err := dnsmsg.VerifyTSIG(raw, key, &dnsmsg.TSIGVerifyOptions{RequestMAC: reqMAC}); err != nil {
		// 応答 TSIG の検証失敗
		return
	}
	// 応答は認証済み
}
err = srv.SendNotify(dst, dfw.UDP, &msg, 3*time.Second, cb)
```

動く例は [`examples/notify-tsig`](../examples/notify-tsig/main.go) を参照してください（鍵を共有するセカンダリも同一プロセスで起動し、往復全体を実演します）。

## ログ

フレームワークのログは `log/slog` を使います。`Config.Log`（`LogConfig`）のゼロ値は、stderr に Info レベル・テキスト形式で出力します。

```go
cfg.Log = dfw.LogConfig{
	Output: dfw.LogStderr,       // LogStdout / LogSyslog も選べる
	Level:  slog.LevelInfo,
	Format: dfw.LogText,         // dfw.LogJSON も可
	// Syslog 出力時のみ:
	SyslogTag:      "dfw",
	SyslogFacility: dfw.SyslogDaemon,
}
```

ハンドラから同じストリームに書くには `srv.Logger()` を使います。

## 統計と Prometheus

`Config.Metrics`（`MetricsConfig`）で設定します。ゼロ値はカウンタをメモリに保持し定期的にログ出力しますが、HTTP エンドポイントは公開しません。

```go
cfg.Metrics = dfw.MetricsConfig{
	Listeners:   []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9153")},
	Path:        "/metrics",
	AllowFrom:   []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	Namespace:   "dfw",
	LogInterval: time.Minute, // 負値で定期ログ無効
}
```

- `Listeners` が nil なら `127.0.0.1:9153` と `[::1]:9153`。非 nil の空スライスなら HTTP を無効化（カウンタは保持）。
- `AllowFrom` が nil ならループバックのみスクレイプ可。
- ライブ統計は `srv.Stats()` から参照でき、ピーク値のリセットもできます。

## クエリログ

受信クエリ・送信応答を 1 行ずつ記録できます。`Config.QueryLog`（`*QueryLogConfig`）に設定します。

```go
cfg.QueryLog = &dfw.QueryLogConfig{
	Writer:  os.Stdout,
	Format:  dfw.QueryLogJSON,   // または QueryLogBase64（ワイヤ形式の base64）
	Queries: true,
	Replies: true,
}
```

ログ出力は直列化されるので `Writer` は並行安全でなくて構いません。

## 既定の応答を上書きする

フレームワークは一定の条件で既定の応答を返します。`Config.DefaultResponses`（`DefaultResponseConfig`）で個別に無効化できます（無効化するとその条件では何も送らなくなります）。

| フィールド | 既定の応答 | 条件 |
|-----------|-----------|------|
| `DisableFormErr` | FORMERR | 解析不能なクエリ |
| `DisableNotImp` | NOTIMP | 未対応の OPCODE |
| `DisableServFail` | SERVFAIL | ハンドラがエラー / 無応答 |
| `DisableBadVers` | BADVERS | 未対応の EDNS バージョン |

## 異常応答の生成（リゾルバ検証用）

フルリゾルバの挙動検証のために、意図的に異常な応答を返す低レベル API が用意されています。

- `w.Drop()` — 無応答（タイムアウトを誘発）。
- `w.Delay(d)` — 応答を遅延。
- `w.ReplyRaw(b)` — 任意のバイト列をそのまま送出（不正パケットの再現）。
- `w.ReplyRawTCP(length, b)` — TCP 長プレフィックスを本体長と食い違わせる。
- `w.Reply(m, dfw.WithoutEDNS())` 等 — 正規化を部分的に外し、サイズ超過や TC 不整合などを再現。

これらを使った実例は `examples/resolver-test/`（drop・遅延・切り詰め・不正バイト列）、大応答の検証は `examples/bigreply/`（TCP 上限 65535B 近傍）にあります。性能評価は [performance.md](performance.md) を参照してください。

---

関連ドキュメント: [Getting Started](getting-started.md) / [API リファレンス](api-reference.md) / [公開 API 設計](api-design.md)
