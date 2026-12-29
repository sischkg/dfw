# DFW

DNS権威サーバを開発するためのGo言語フレームワーク。

受信したDNSクエリの解析とリプライの組み立てはフレームワークが担い、応答内容の生成はフレームワーク利用者が行う。DNSメッセージの解析・作成には [dnsmsg](https://github.com/sischkg/dnsmsg) を使用する。

## 想定する用途

* DNSを利用したロードバランスを行うためのDNSサーバ(gdnsdのようなもの)
* DNSフルリゾルバの動作確認。特に、異常な動作をする権威DNSサーバに対するフルリゾルバの挙動を確認する用途。

## DNSSEC

DNSSECにも対応する。

* `dnssec-keygen` で作成した鍵(KSK・ZSK・CSK、複数可)を読み込める。
* RRsetやゾーン全体をオンラインで署名できる。ロードバランスのために動的生成したRRsetの署名も可能。
* NSEC・NSEC3応答の生成機能を提供する。
* 動作確認用途として、不正なRRSIGや不整合なNSEC/NSEC3チェーンなど、意図的に異常なDNSSEC応答も生成できる。

## ゾーンファイルの読み込み

* RFC 1035 のマスターファイル（BIND・NSD共通構文のゾーンファイル）を `dfw.ZoneSet` で読み込める（パースは dnsmsg に委譲）。
* 複数ゾーンを origin で検索し、クエリ名に対する最長一致でゾーンを選択できる。
* `$INCLUDE`・`$GENERATE` は未対応。詳しくは[使用方法ガイド](docs/guide.md)参照。

## 必要環境

* Go 1.27 以降
* Linux（開発・テスト環境）

## インストール

```sh
go get github.com/sischkg/dfw
```

## 使い方

応答生成のハンドラを書き、`dfw.New` → `Start` でサーバを起動する。待受・解析・EDNS・TSIG・統計・ログ・graceful shutdown はフレームワークが担う。

```go
package main

import (
	"log"
	"net/netip"

	"github.com/sischkg/dfw"
	"github.com/sischkg/dnsmsg"
)

func main() {
	cfg := dfw.Config{
		Listeners: []dfw.ListenConfig{
			{Transport: dfw.UDP, AddrPort: netip.MustParseAddrPort("127.0.0.1:8053")},
			{Transport: dfw.TCP, AddrPort: netip.MustParseAddrPort("127.0.0.1:8053")},
		},
	}
	srv, err := dfw.New(cfg, dfw.HandlerFunc(serve))
	if err != nil {
		log.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	<-srv.Done() // SIGTERM/SIGINT で graceful shutdown
}

func serve(w dfw.ResponseWriter, r *dfw.Request) error {
	resp := &dnsmsg.Message{
		ID: r.Message.ID, QR: dnsmsg.QRResponse, AA: 1,
		QDCOUNT:         uint16(len(r.Message.QuestionSection)),
		QuestionSection: r.Message.QuestionSection,
	}
	// ... 応答を組み立てる ...
	return w.Reply(resp)
}
```

Listen を省略すると既定で `0.0.0.0:53` と `[::]:53` の UDP/TCP を待ち受ける（53番は特権ポート）。

## ビルド・テスト

```sh
go build ./...
go test ./...
```

## サンプル・スケルトン

- `examples/loadbalancer/` — ラウンドロビンのDNSロードバランサ（gdnsd的）。
- `examples/resolver-test/` — 意図的に異常な応答（drop・遅延・切り詰め・不正バイト列など）を返し、フルリゾルバの挙動を検証するサーバ。
- `examples/bigreply/` — TCP上限(65535B)近傍の大きな応答を返すサーバ。フルリゾルバの大応答処理の検証用。`loadtest` サブコマンドでスループットも計測できる（dnsperfは約16KBまでしか測れないため）。
- `examples/dnssec-nsec/` — DNSSEC署名済みゾーン（NSEC）。起動時にEd25519鍵を生成し、ゾーンを署名してRRSIG付きで応答する。
- `examples/dnssec-nsec3/` — DNSSEC署名済みゾーン（NSEC3）。NSEC3PARAMも公開する。
- `examples/multizone/` — 複数ゾーンを1サーバで提供（親 example.com・同居する子 sub.example.com・無関係な example.net の3ゾーン）。最長一致によるゾーン選択と委譲（referral）を実演。
- `examples/loadzone/` — 未署名のマスターファイル（RFC 1035）を `dfw.ZoneSet` で読み込んで提供。肯定応答・CNAME 追跡・委譲 referral・NODATA/NXDOMAIN（SOA 付き）を実演。
- `examples/loadzone-signed/` — `dnssec-keygen`/`dnssec-signzone` でオフライン署名済みのゾーンファイルを `dfw.ZoneSet` で読み込み、そのまま配信（NSEC）。RRSIG 付き応答と NSEC による不在証明を `delv` で完全検証。
- `examples/custom-metrics/` — 利用者が独自の Prometheus メトリクス（ゾーンごとのクエリ数 `myapp_zone_queries_total{zone}`）を `MetricsConfig.Collectors` で追加し、標準メトリクスと同じ `/metrics` で公開する実演。
- `examples/notify-tsig/` — TSIG 署名した NOTIFY を送り、応答の TSIG を検証する実演（送信側）。opcode/QR を設定してから署名する手順と、`NotifyCallback` の生ワイヤによる応答 TSIG 検証を示す。既定では鍵を共有するセカンダリも同一プロセスで起動し、外部設定なしで往復が完結する。
- `skeleton/` — ハンドラだけ書けば動く雛形。

```sh
go run ./examples/loadbalancer -listen 127.0.0.1:8053 -pool 192.0.2.1,192.0.2.2,192.0.2.3
dig @127.0.0.1 -p 8053 www.example.com A

go run ./examples/resolver-test -listen 127.0.0.1:8053
dig @127.0.0.1 -p 8053 drop.example.com A    # 無応答
dig @127.0.0.1 -p 8053 truncate.example.com A # TCビット

go run ./examples/bigreply -listen 127.0.0.1:8053 -size 64000
dig @127.0.0.1 -p 8053 +tcp big.example.com A  # 約64KB・全件・TCビットなし
go run ./examples/bigreply/loadtest -server 127.0.0.1:8053 -c 30 -d 10s

go run ./examples/dnssec-nsec -listen 127.0.0.1:8053
dig @127.0.0.1 -p 8053 +dnssec www.example.com A  # A + RRSIG

go run ./examples/dnssec-nsec3 -listen 127.0.0.1:8053
dig @127.0.0.1 -p 8053 +dnssec example.com NSEC3PARAM

go run ./examples/multizone -listen 127.0.0.1:8053
dig @127.0.0.1 -p 8053 a.sub.example.com A        # 子ゾーンが権威応答
dig @127.0.0.1 -p 8053 host.deleg.example.com A   # 委譲（referral）

go run ./examples/loadzone -listen 127.0.0.1:8053  # 未署名ゾーンファイルをロード
dig @127.0.0.1 -p 8053 www.example.com A          # 192.0.2.10
dig @127.0.0.1 -p 8053 ftp.example.com A          # CNAME -> www + A
dig @127.0.0.1 -p 8053 nope.example.com A         # NXDOMAIN

go run ./examples/loadzone-signed -listen 127.0.0.1:8053  # 署名済みゾーンファイルをロード
delv @127.0.0.1 -p 8053 -a examples/loadzone-signed/example.com.anchor +root=example.com www.example.com A   # fully validated

go run ./examples/notify-tsig                             # 同一プロセスのセカンダリへ署名 NOTIFY を送り応答 TSIG を検証
go run ./examples/notify-tsig -run-demo-secondary=false -secondary 192.0.2.53:53  # 同一鍵を知る外部セカンダリへ送る

go run ./skeleton -listen 127.0.0.1:8053
```

## 利用者向けドキュメント

* [Getting Started](docs/getting-started.md) — 導入と最小のサーバ
* [使用方法ガイド](docs/guide.md) — 機能別の詳しい使い方（EDNS・TSIG・DNSSEC・AXFR・NOTIFY・ログ・統計・異常応答など）
* [API リファレンス](docs/api-reference.md) — 公開 API の一覧

## 設計ドキュメント

* [公開API設計](docs/api-design.md)

## ドキュメント

* [要件定義](docs/requirements.md)
* [性能評価結果](docs/performance.md)
* [TODO](docs/todo.md)

## ライセンス

MIT License
