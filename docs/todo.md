# DFW TODO

DFWの開発タスク一覧。要件は [requirements.md](requirements.md) を参照。

凡例: `[ ]` 未着手 / `[~]` 進行中 / `[x]` 完了

---

## 1. 未決定項目（優先度順）

実装方針を決める前に合意が必要な項目。上ほど優先度が高い。

1. [x] **dnsmsg の提供機能の棚卸し** — 完了。結果は [dnsmsg-audit.md](dnsmsg-audit.md)。dnsmsgがDNSプロトコル処理（解析・組み立て・EDNS0・TSIG・DNSSEC・NSEC/NSEC3・ゾーン署名・異常変異）の大部分を提供し、DFWはネットワーク層・運用層・正常応答の補助処理を担うと判明。
2. [x] **公開APIの形** — 完了。結果は [api-design.md](api-design.md)。`ResponseWriter`方式を採用（`ServeDNS(w ResponseWriter, r *Request) error`）。応答は`Reply`（正常経路、AXFRは複数回）/`ReplyRaw`（生バイト）/`Delay`/`Drop`、正常化抑止は`ReplyOption`で表現。ライフサイクルは`New`/`Start`/`Shutdown(ctx)`、Config構造体に各種パラメータを集約。
3. [x] **モジュール・パッケージ構成** — 完了。結果は [api-design.md](api-design.md#7-モジュールパッケージ構成)。モジュールパス`github.com/sischkg/dfw`、go.mod最小Goバージョン`1.27`、ルート単一公開パッケージ`dfw`＋実装詳細を`internal/`に隠す構成。
4. [x] **DNSSEC詳細** — 完了。結果は [api-design.md](api-design.md#8-dnssec-詳細)。対応アルゴリズムはdnsmsg全セット(5,7,8,10,13,14,15)、鍵は`dnssec-keygen`の.key/.private（KSK/ZSK/CSK複数、`DNSSECKeyStore`で集合管理）、RRSIG有効期間の既定はinception=now-1h/expiration=now+30d（上書き可）、NSEC3は`NSEC3Params`構造体で指定・既定はRFC 9276（iterations=0/salt=空/OptOut=false）。
5. [x] **TSIG詳細** — 完了。結果は [api-design.md](api-design.md#9-tsig-詳細)。対応アルゴリズムはdnsmsgのSupportedTSIGAlgorithms()全セット（HMAC-MD5含む）、fudgeの既定は300秒（上書き可）。鍵集合管理は`TSIGKeyStore`。
6. [x] **ログの実装方針** — 完了。結果は [api-design.md](api-design.md#10-ログの実装方針)。`log/slog`を採用し公開面に出す、レベルはDebug/Info/Warn/Error（既定Info、性能モードはError）、出力先はstdout/stderr/syslog、syslogファシリティ既定は`LOG_DAEMON`。
7. [x] **統計/Prometheusの実装方針** — 完了。結果は [api-design.md](api-design.md#11-統計--prometheus-の実装方針)。`prometheus/client_golang`を採用、未知QTYPE/RCODEは単一バケット(`UNKNOWN`)に丸めてカーディナリティ有界化。`MetricsConfig`に設定集約。
8. [x] **シグナルの扱い** — 完了。結果は [api-design.md](api-design.md#12-シグナルの扱い)。SIGTERM/SIGINTでgraceful shutdown、SIGHUPリロードは対象外。ハンドラはフレームワークが既定で設置（`Config.HandleSignals`、既定true、opt-out可）。
9. [x] **ソケット処理方針（性能に影響）** — 完了。結果は [api-design.md](api-design.md#13-ソケット処理方針性能に影響)。UDPは`SO_REUSEPORT`が使える環境では複数ソケット（既定ソケット数=GOMAXPROCS）、使えない環境では単一ソケットに自動フォールバック（どちらでも動作、性能試験はLinuxのみ）。TCPはリスナごとacceptループ1本＋接続ごとgoroutine、同時接続数は`MaxTCPConns`セマフォで制限。
10. [x] **テスト方針** — 完了。結果は [api-design.md](api-design.md#14-テスト方針)。単体はGo標準testingのテーブル駆動、結合はプログラムクライアント＋dig/delv併用（delvでDNSSEC検証）、性能計測はdnsperf。devcontainerに`dnsutils`・`dnsperf`追加が必要。
11. [x] **CIの有無・構成** — 完了。結果は [api-design.md](api-design.md#ci)。GitHub Actions（ubuntu-latest、Go 1.27）でgofmt→go vet→golangci-lint→go build→go test（単体＋結合、dnsutils導入）。性能試験(dnsperf)はCIゲートに含めずローカル/手動。

---

## 2. 決定済みだが未実装（優先度順）

要件として確定済みの機能。不具合もここに記載する。上ほど優先度が高い。
（※「1. 未決定項目」の設計が固まってから着手するものを含む）

### 基盤

1. [x] プロジェクト初期化（go.mod、パッケージ雛形）— `go.mod`(module github.com/sischkg/dfw, go 1.27)、ルートパッケージ`dfw`の`doc.go`、MIT `LICENSE`を作成。build/vet/gofmtクリーン。
2. [x] Config構造体とサーバのライフサイクル（起動・停止）— `config.go`/`server.go`。`New`/`Start`/`Shutdown(ctx)`/`Done()`、`Config`に全パラメータ集約。
3. [x] UDP/TCPのListen（複数アドレス・ポート、既定 0.0.0.0:53, [::]:53）— `udp.go`/`tcp.go`。`DefaultListeners()`、SO_REUSEPORT対応。
4. [x] 停止処理（停止関数・systemctl stop・シグナル、graceful shutdown でのログフラッシュ）— `server.go`。SIGTERM/SIGINT、クエリ/リプライログのflush。

### クエリ処理（コア）

5. [x] メッセージ受信・解析・ハンドラ呼び出し・応答（UDP/TCP共通）— `server.go`(`dispatch`)、`responsewriter.go`。
6. [x] リクエスト情報の受け渡し（送信元/先アドレス・ポート、受信WireFormat）— `request.go`、`Request`。
7. [x] エラー・不正メッセージ時の既定応答（FORMERR / NOTIMP / SERVFAIL、利用者による上書き・無効化）— `errors.go`、`DefaultResponseConfig`。
8. [x] EDNS0の処理（ペイロードサイズ尊重・既定1232、TCビット切り詰め、BADVERS、DOビット参照）— `edns.go`、`normalize.go`。
9. [x] TCPコネクション管理（同時接続数上限=既定20、アイドルタイムアウト=既定1秒、1接続1クエリ、AXFR例外）— `tcp.go`、セマフォ。

### プライマリ機能

10. [x] AXFR応答（TCPのみ、複数メッセージ分割送信、利用者がdnsmsg.Message作成）— `ResponseWriter.Reply`の複数回呼び出しで対応。
11. [x] AXFRのアクセス制御（送信元IP・TSIG鍵、デフォルト拒否）— `axfr.go`、`AXFRPolicy`。
12. [x] NOTIFY送信（手動、UDP/TCP選択、応答コールバック、タイムアウト）— `notify.go`、`SendNotify`/`NotifyCallback`。

### セキュリティ/DNSSEC

13. [x] TSIG（鍵管理、クエリ/AXFR/NOTIFYの検証・署名、BADKEY/BADSIG/BADTIME）— `tsig.go`、`TSIGKeyStore`。
14. [x] DNSSEC鍵の読み込み（dnssec-keygen形式、KSK/ZSK/CSK、複数）— `dnssec.go`、`DNSSECKeyStore`。
15. [x] RRsetの署名関数（動的RRset・ゾーン全体のオンライン署名）— `dnssec.go`、`SignRRSet`/`SignZone`/`SignZoneNSEC3`。
16. [x] NSEC・NSEC3応答の生成 — `SignZone`/`SignZoneNSEC3`（dnsmsgのNSEC/NSEC3生成を利用）、`NSEC3Params`。

### 動作確認用の低レベルインターフェース

17. [x] 正常化処理の抑止（応答ごと）— `response.go`、`ReplyOption`(`WithoutCountFixup`/`WithoutEDNS`/`WithoutTSIG`/`WithoutNormalize`)。
18. [x] 任意のバイト列による応答（TCP長さフィールドの任意指定を含む）— `ReplyRaw`/`ReplyRawTCP`。
19. [x] dnsmsg.Message→WireFormat変換インターフェース（利用者実行）— 利用者がdnsmsgで組み立て`ReplyRaw`で送出。
20. [x] 応答の遅延・無応答（ドロップ）— `ResponseWriter.Delay`/`Drop`。
21. [x] ヘッダ・フラグの任意操作 — 利用者がdnsmsg.Messageの公開フィールドを設定し`Reply`/`ReplyRaw`。
22. [x] DNSSEC関連の異常応答（不正RRSIG、不整合NSEC/NSEC3）— 署名ヘルパ＋`ReplyRaw`/正常化抑止の組合せで構成可能。

### 運用機能

23. [x] ログ出力（標準出力/標準エラー/SYSLOG）— `log.go`、slog + syslogハンドラ。
24. [x] 統計情報の記録（counter/gauge、TCP同時接続数の現在値・ピーク値とリセット）— `metrics.go`、`Stats().resetPeak()`相当。
25. [x] 統計の定期ログ出力（既定1分、ピーク値の自動リセットオプション）— `server.go`、`MetricsConfig.LogInterval`/`ResetPeakOnLog`。
26. [x] Prometheus metrics（既定 127.0.0.1:9153/[::1]:9153、接続元IP制限、命名規約準拠）— `metrics_http.go`。
27. [x] クエリ・リプライログ（JSON / base64 wireformat）— `querylog.go`、`QueryLogConfig`。

### 提供物

28. [x] サンプルコード（ロードバランス用、フルリゾルバ動作確認用）— `examples/loadbalancer`、`examples/resolver-test`。
29. [x] スケルトン（雛形）— `skeleton/`。

### 性能

30. [x] 性能計測と 5000qps 目標の達成確認（UDP、drop率1%以下、同時並列数30）— dnsperf計測で **約79,500 qps / drop 0%**（同時並列30、10秒）。目標5000qpsを大きく達成。

### 不具合

（現時点でなし）

---

## 3. 実装済み

### ドキュメント・環境

- [x] 要件定義（docs/requirements.md）
- [x] dnsmsg 機能棚卸し（docs/dnsmsg-audit.md）
- [x] dnsmsg への機能追加要件（docs/dnsmsg-requirements.md）— 必須はEDNS拡張RCODE(BADVERS)表現、推奨はOPCODE/RCODE定数。いずれもdnsmsg側で実装済み（`05aef83`, PR #1）
- [x] README（概要・DNSSEC用途・使い方・ビルド/サンプル実行手順）
- [x] devcontainer（Go 1.27、node、dnsutils・dnsperf）
- [x] CI（GitHub Actions: gofmt/vet/golangci-lint/build/test）
- [x] .gitignore、git初期化・初回コミット
