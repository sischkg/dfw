# フルリゾルバ相互運用テスト（Docker Compose）

DFW で作った**権威サーバ**を、主要なフルリゾルバ 4 種から利用できることを確認する
統合テストです。各リゾルバが DFW 権威サーバに問い合わせ、`example.com` の名前解決が
できることを検証します。

- **権威サーバ** `auth` … このリポジトリからビルドした DNS サーバ
  （未署名の `examples/loadzone`、`example.com` の権威）。`192.168.128.10`。
- **フルリゾルバ**（いずれも `example.com` を権威サーバへ stub/forward）
  - BIND 9 … `192.168.128.201`
  - Unbound … `192.168.128.202`
  - PowerDNS Recursor … `192.168.128.203`
  - Knot Resolver … `192.168.128.204`
- **client** … `dig`（bind-tools）を持つ検証用コンテナ。`192.168.128.100`。

ネットワークは `docker-compose-sample.yaml` に倣い `inet`（`192.168.128.0/24`）。

## 実行

Docker と docker compose プラグインが必要です。本リポジトリの dev container では
docker-outside-of-docker（DooD）でホストの Docker を利用でき、ワークスペースが
ホストと同一の絶対パスにマウントされるため、そのまま実行できます。

```sh
test/fullresolver/run-tests.sh
```

スクリプトは stack をビルド・起動し、client コンテナから各リゾルバへ `dig` して
以下を確認し、全て成功した場合のみ終了コード 0 を返します（終了時に stack を破棄）。

| 確認 | 期待 |
|---|---|
| `www.example.com A` | `192.0.2.10`（肯定応答） |
| `nope.example.com A` | `NXDOMAIN`（否定応答） |

手動で確認する場合:

```sh
cd test/fullresolver
docker compose up -d --build
docker compose exec client dig @192.168.128.201 www.example.com A   # BIND 9 経由
docker compose exec client dig @192.168.128.202 www.example.com A   # Unbound 経由
docker compose exec client dig @192.168.128.203 www.example.com A   # PowerDNS Recursor 経由
docker compose exec client dig @192.168.128.204 www.example.com A   # Knot Resolver 経由
docker compose down -v
```

## DNSSEC について

このテストは**名前解決の相互運用**を確認するもので、DNSSEC 検証は全リゾルバで
無効にしています。ネットワークは隔離されており、ルートゾーンが存在しないため
`example.com` の信頼チェーンを辿れない（検証を有効にすると DS を引けず SERVFAIL に
なる）からです。

DNSSEC 込みで確認したい場合は、権威サーバを署名済みの `examples/loadzone-signed` に
差し替え、各リゾルバに `example.com` の DNSKEY を**トラストアンカー**として設定し
（island of trust）、検証を有効化します。`examples/loadzone-signed` 単体での
`delv` による検証は同ディレクトリの README を参照。

## 構成ファイル

| パス | 役割 |
|---|---|
| `docker-compose.yaml` | サービス定義（権威・4 リゾルバ・client） |
| `auth/Dockerfile` | リポジトリから `examples/loadzone` をビルドして実行 |
| `bind9/named.conf` | BIND 9: `example.com` を `type static-stub` |
| `unbound/` | Unbound: `stub-zone`（`stub-no-nameservers`）、iterator のみ |
| `pdns/` | PowerDNS Recursor: `forward-zones=example.com=...`、`dnssec=off` |
| `knot-resolver/config.yaml` | Knot Resolver 6: `forward`（`authoritative: true`） |
| `client/Dockerfile` | `dig` 用コンテナ |
| `run-tests.sh` | 起動・検証・破棄を行うテストランナー |

> 注: リゾルバのイメージ・バージョン（BIND 9.20、Knot Resolver 6.5.1、
> PowerDNS Recursor は Debian bookworm 版、Unbound は Alpine 版）に依存します。
> バージョンを変える場合は設定キーの互換性に注意してください。本ディレクトリは
> Docker 環境での `run-tests.sh` 実行による検証を前提としています。
