# Getting Started

DFW は、権威 DNS サーバを開発するための Go フレームワークです。待受・パケットの送受信・DNS メッセージの解析・EDNS(0) のサイズ処理と切り詰め・TSIG・DNSSEC 署名補助・AXFR・NOTIFY・ログ・統計・graceful shutdown をフレームワークが担い、利用者は **応答内容の生成** だけを書きます（`net/http` のハンドラに近いモデルです）。

- 詳しい使い方 → [使用方法ガイド](guide.md)
- 型・関数の一覧 → [API リファレンス](api-reference.md)
- 設計の背景 → [公開 API 設計](api-design.md)

## 必要環境

- Go 1.27 以降
- Linux（開発・テスト環境。`IP_PKTINFO` / `SO_REUSEPORT` を利用）

## インストール

```sh
go get github.com/sischkg/dfw
```

DNS メッセージの構築・解析には [dnsmsg](https://github.com/sischkg/dnsmsg) を使います。ハンドラは `*dnsmsg.Message` を組み立てて応答します。

```sh
go get github.com/sischkg/dnsmsg
```

## 最小のサーバ

ハンドラを 1 つ書き、`dfw.New` → `Start` で起動します。以下はすべての A クエリに `192.0.2.1` を返す最小例です。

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
	log.Print("listening on 127.0.0.1:8053")

	<-srv.Done() // SIGTERM / SIGINT で graceful shutdown
}

// serve は 1 クエリごとに呼ばれる。応答を組み立てて w.Reply で返す。
func serve(w dfw.ResponseWriter, r *dfw.Request) error {
	resp := &dnsmsg.Message{
		ID:              r.Message.ID,
		QR:              dnsmsg.QRResponse,
		AA:              1,
		RD:              r.Message.RD,
		QDCOUNT:         uint16(len(r.Message.QuestionSection)),
		QuestionSection: r.Message.QuestionSection,
	}

	if len(r.Message.QuestionSection) > 0 {
		q := r.Message.QuestionSection[0]
		if q.Type == dnsmsg.TYPE_A {
			resp.AnswerSection = []dnsmsg.ResourceRecord{{
				Name:  q.QName,
				Class: dnsmsg.CLASS_IN,
				Type:  dnsmsg.TYPE_A,
				TTL:   300,
				RData: dnsmsg.NewRecordA([4]byte{192, 0, 2, 1}),
			}}
		}
	}

	return w.Reply(resp)
}
```

## 実行して確認する

```sh
go run .
```

別のターミナルから `dig` で問い合わせます。

```sh
dig @127.0.0.1 -p 8053 www.example.com A
```

```
;; ANSWER SECTION:
www.example.com.	300	IN	A	192.0.2.1
```

`Ctrl-C`（SIGINT）でサーバは graceful shutdown します。

> **ポート 53 について**: `Listeners` を省略すると既定で `0.0.0.0:53` と `[::]:53` の UDP/TCP を待ち受けます。53 番は特権ポートなので、`root` で実行するか `setcap cap_net_bind_service=+ep` を付与してください。開発中は上の例のように 8053 など非特権ポートを使うのが簡単です。

## 押さえておく 3 つの要点

1. **ハンドラ** — `func(w dfw.ResponseWriter, r *dfw.Request) error` を書きます。`dfw.HandlerFunc` で関数をそのまま `Handler` にできます。
2. **リクエスト** — `r.Message` が解析済みのクエリです。`r.Transport` / `r.LocalAddr` / `r.RemoteAddr` / `r.EDNS` / `r.TSIG` から付随情報を読めます。
3. **応答** — 通常は `w.Reply(resp)`。1 クエリにつき `Reply`・`ReplyRaw`・`Drop` のいずれか 1 つ（終端動作）を行います。ハンドラが何もせず `nil` を返すと、フレームワークが既定の応答（既定では SERVFAIL）を返します。

## 雛形（skeleton）から始める

`skeleton/` ディレクトリをコピーし、`serve()` の中身を書き換えるのが最短です。待受・解析・EDNS・TSIG・統計・ログ・graceful shutdown はそのまま使えます。

```sh
go run ./skeleton -listen 127.0.0.1:8053
dig @127.0.0.1 -p 8053 example.com A
```

## 次に読むもの

- 用途別の実装例: [使用方法ガイド](guide.md)（ロードバランス、EDNS、TSIG、DNSSEC 署名、NSEC/NSEC3、AXFR、NOTIFY、ログ・統計、異常応答の生成）
- 全 API の詳細: [API リファレンス](api-reference.md)
- 動作する完成例: リポジトリの `examples/`（`loadbalancer` / `resolver-test` / `bigreply` / `dnssec-nsec` / `dnssec-nsec3` / `multizone`）
