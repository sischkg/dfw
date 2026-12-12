# loadzone-signed

DFW のサンプル: **オフラインで署名済みのゾーンファイル**（`dnssec-keygen` + `dnssec-signzone` で作成）を `dfw.ZoneSet` で読み込み、そのまま配信する。

実行時には一切署名しない。同梱の `example.com.signed`（DNSKEY・RRSIG・NSEC を含むマスターファイル）を読み込み、

- 肯定応答は DO ビット付きクエリに対して RRSIG を添付、
- NODATA はクエリ名の NSEC（+RRSIG）を権威セクションに、
- NXDOMAIN は対象名を網羅する NSEC と、クロージャのワイルドカードを網羅する NSEC（+RRSIG）、および SOA（+RRSIG）を返す。

署名は NSEC（RFC 4034）。

## 実行と検証（delv, island of trust）

```sh
go run ./examples/loadzone-signed -listen 127.0.0.1:8053

A=examples/loadzone-signed/example.com.anchor
delv @127.0.0.1 -p 8053 -a "$A" +root=example.com www.example.com A    # ; fully validated
delv @127.0.0.1 -p 8053 -a "$A" +root=example.com example.com DNSKEY   # ; fully validated
delv @127.0.0.1 -p 8053 -a "$A" +root=example.com www.example.com TXT  # ; negative response, fully validated (NODATA)
delv @127.0.0.1 -p 8053 -a "$A" +root=example.com nope.example.com A   # ; negative response, fully validated (NXDOMAIN)
```

`example.com.anchor` は、署名に使った鍵の DNSKEY を delv のトラストアンカー形式で記したもの。

## 同梱ファイル

| ファイル | 内容 |
|---|---|
| `example.com.zone` | 未署名の元ゾーン（署名の入力） |
| `example.com.signed` | 署名済みゾーン（`go:embed` で取り込み、サンプルが配信） |
| `example.com.anchor` | delv 用トラストアンカー（KSK の公開鍵） |

## 署名済みファイルの作り方（再生成手順）

署名は静的なため **RRSIG には有効期限がある**。期限切れで delv が
`RRSIG has expired` 等を報告したら、以下で再生成する。BIND 9 の
`dnssec-keygen` / `dnssec-signzone`（`bind9-utils` パッケージ）を使う。

```sh
cd examples/loadzone-signed

# 1) 署名鍵（Ed25519 CSK）を生成する。
#    -f KSK で SEP(257) を立て、単一鍵で全 RRset を署名する構成にする。
dnssec-keygen -a ED25519 -f KSK -K . example.com.
#   => Kexample.com.+015+NNNNN.key / .private が生成される

# 2) ゾーンを署名する。
#    -S     スマート署名（鍵ディレクトリの鍵を使う）
#    -z     KSK フラグを無視して全 RRset を署名（単一 CSK 運用）
#    -x     DNSKEY RRset は KSK のみで署名
#    -o     ゾーンの origin
#    -e +N  署名の有効期間（秒）。ここでは約 1 年
#    -f     出力ファイル名
dnssec-signzone -S -z -x -o example.com. -K . -e +31536000 \
    -f example.com.signed example.com.zone

# 3) トラストアンカーを更新する。
#    生成された .key の DNSKEY（flags 257）の公開鍵 base64 を
#    example.com.anchor の static-key に反映する。Ed25519 の base64 は
#    4 の倍数長になるよう必要なら末尾に '=' を補う。
cat Kexample.com.+015+NNNNN.key   # ; 257 3 15 の行末の base64 を使う
```

生成された `.private` は秘密鍵素材なのでリポジトリにはコミットしない
（このサンプルの鍵は使い捨て。配信・検証には `example.com.signed` と
公開鍵アンカーだけで足りる）。

> メモ: このサンプルが成立するには、dnsmsg の `ParseZone` が
> `dnssec-signzone` のネイティブ出力（`( )` 折り返しの base64 と
> `YYYYMMDDHHmmSS` 形式の日時）を読める必要がある（dnsmsg 修正 #5・#6、
> `docs/dnsmsg-fix-request.md`）。
