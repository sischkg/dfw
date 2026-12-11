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
- `skeleton/` — ハンドラだけ書けば動く雛形。

```sh
go run ./examples/loadbalancer -listen 127.0.0.1:8053 -pool 192.0.2.1,192.0.2.2,192.0.2.3
dig @127.0.0.1 -p 8053 www.example.com A

go run ./examples/resolver-test -listen 127.0.0.1:8053
dig @127.0.0.1 -p 8053 drop.example.com A    # 無応答
dig @127.0.0.1 -p 8053 truncate.example.com A # TCビット

go run ./skeleton -listen 127.0.0.1:8053
```

## 設計ドキュメント

* [公開API設計](docs/api-design.md)
* [dnsmsg 機能棚卸し](docs/dnsmsg-audit.md) / [dnsmsg への追加要件](docs/dnsmsg-requirements.md)

## ドキュメント

* [要件定義](docs/requirements.md)
* [TODO](docs/todo.md)

## ライセンス

MIT License
