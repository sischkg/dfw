# dnsmsg 機能棚卸し

DFWが依存する [dnsmsg](https://github.com/sischkg/dnsmsg) の提供機能を調査し、DFWの要件（[requirements.md](requirements.md)）に対して「dnsmsgで提供される／DFWで実装が必要」を切り分けた結果。

* 調査対象: `github.com/sischkg/dnsmsg` master
* 調査コミット: `49e6894`（docs: document InferDNSSECKeyNameFromFileName in docs/dnssec.md）
* モジュールパス: `github.com/sischkg/dnsmsg` / `go 1.23.2`
* 位置づけ: **DNSメッセージ・DNSSEC・TSIGのメッセージ処理ライブラリ**。クライアント送信（`SendQuery`/`Exchange`）は持つが、**サーバ（リスナ）機能は持たない**。

## 要約

* DNSメッセージの解析・組み立て・シリアライズ、EDNS0、TSIG、DNSSEC（鍵読み込み・署名・NSEC/NSEC3・ゾーン署名・検証）、異常メッセージ生成（Mutation）まで、DFWが必要とするDNSプロトコル処理の大部分をdnsmsgが提供する。
* DFWが実装すべきは主に**ネットワーク層（UDP/TCPのリスナ・接続管理・並行処理）と運用層（鍵/設定の管理、統計、ログ、Prometheus、起動・停止）**、および**正常応答のための補助処理（COUNT算出・EDNSサイズ制限とTC切り詰め・既定エラー応答の組み立て）**。

---

## 要件別の対応状況

### メッセージの受信・解析・応答

| 項目 | dnsmsg | 備考 |
|---|---|---|
| WireFormatの解析 | `ParseWireFormat(w) (Message, error)` | ✅ |
| `Message` 型 | 構造体（ID/QR/OPCODE/各フラグ/RCODE/各COUNT/4セクション、すべて公開フィールド） | ✅ ヘッダ・フラグを直接操作可能 |
| WireFormatへの変換 | `(*WireFormat).WriteWireFormat(msg) uint32` | ✅ |
| JSON変換（クエリ/リプライログ用） | `Message.MarshalJSON` / `UnmarshalJSON` | ✅ |
| base64（クエリ/リプライログ用） | `base64.go` + `WireFormat`（[]byte） | ✅ |

**注意（DFW実装が必要）**: `WriteWireFormat` は `msg.QDCOUNT`/`ANCOUNT`/`NSCOUNT`/`ARCOUNT` を**構造体の値のまま書き出す**（セクション長から自動計算しない）。正常応答ではDFWがセクション長からCOUNTを設定する補助処理を用意する。※この仕様は、意図的にCOUNTを不整合にする異常応答には好都合。

### EDNS0の処理

| 項目 | dnsmsg | 備考 |
|---|---|---|
| OPT RR | `RecordOPT` / `NewRecordOPT` / `ParseRecordOPT` | ✅ |
| OPT設定 | `Message.SetEDNS0(payloadSize, flags, options...)` | ✅ |
| 既定ペイロードサイズ | `EDNS0DefaultPayloadSize = 1232` | ✅ DFWの既定値と一致 |
| DOビット | `EDNS0FlagDO = 0x8000` | ✅ 参照・設定可能 |
| EDNSバージョン | `EDNS0Version = 0` | ✅ |
| EDNSオプション | `EDNSOptionDNSSEC` / `EDNSOptionEDE`(Extended DNS Errors) / `EDNSOptionNSID` / `EDNSOptionRaw`、`RegisterEDNSOptionParser` | ✅ COOKIE等はRawまたは拡張登録 |

**DFW実装が必要**: 応答サイズ上限の判定と**TCビット切り詰めのロジック**、BADVERS応答の組み立て（RCODEはDFWが設定）。

### TSIGの処理

| 項目 | dnsmsg | 備考 |
|---|---|---|
| 鍵 | `TSIGKey` / `NewTSIGKey` / `NewTSIGKeyFromString` | ✅ |
| 対応アルゴリズム | `SupportedTSIGAlgorithms()`、`TSIGAlgHMACMD5` 他（テーブル駆動） | ✅ |
| 署名 | `Message.SignTSIG(key, opts) (ResourceRecord, error)` | ✅ |
| 検証 | `Message.VerifyTSIG` / `VerifyTSIG(w, key, opts)` | ✅ |
| オプション | `TSIGOptions`（TimeSigned/Fudge/Error/OtherData/RequestMAC/TimersOnly） | ✅ `TSIGDefaultFudge = 300` |
| エラー | `TSIGErrorBadKey/BadSig/BadTime/BadAlg/BadMode/BadName/BadTrunc`、`NewUnsignedTSIGResponse` | ✅ BADKEY/BADSIG/BADTIME対応 |
| マルチメッセージ（AXFR） | `TSIGOptions.TimersOnly`（RFC 8945 5.3.1） | ✅ AXFRのTSIGに対応 |

**DFW実装が必要**: 鍵の集合管理（鍵ストア）、検証結果に応じた応答フロー。

### DNSSECの処理

| 項目 | dnsmsg | 備考 |
|---|---|---|
| 鍵読み込み（dnssec-keygen） | `ReadDNSSECKeyPair(baseName)` / `ReadDNSSECKeyFiles(key, private)` / `ReadKeyFile` / `ReadPrivateKeyFile` / `Parse*` / `InferDNSSECKeyNameFromFileName` | ✅ `.key`/`.private` 対応 |
| KSK/ZSK/CSK | `DNSSECKey.Flags`（256=ZSK, 257=KSK/SEP）。CSKはSEP付きを署名両用に使う | ✅ 鍵は個別に読み込み、集合管理はDFW |
| 対応アルゴリズム | `SupportedDNSSECAlgorithms()` = 5,7,8,10,13,14,15（RSASHA1〜ED25519） | ✅ ED448(16)は非対応 |
| crypto.Signer化 | `NewDNSSECSigner(key)` | ✅ |
| RRset署名 | `SignRRSet(rs, signer, alg, keyTag, signerName, inception, expiration)` | ✅ 動的RRsetのオンライン署名可 |
| ゾーン全体署名 | `Zone.Sign(...)` / `Zone.SignNSEC3(...)` → `[]ResourceRecord` | ✅ オンラインでゾーン署名 |
| 署名オプション | `DNSSECSignOptions`（Inception=0は現在時刻、Expiration=0は無期限） | ✅ 有効期間の既定挙動あり |
| NSEC/NSEC3 | `RecordNSEC` / `RecordNSEC3` / `RecordNSEC3PARAM` + `Zone.SignNSEC3` | ✅ チェーン生成可 |
| 検証 | `VerifyRRSet` / `VerifyRRSetWithDNSKEY`、`DNSKEY`/`DS`/`DNSSECKeyTag` | ✅ テスト・リゾルバ検証側に有用 |

**DFW実装が必要**: 複数鍵の集合管理（KSK/ZSK/CSKの選択ロジック）、オンライン署名を応答生成に組み込む配線。

### プライマリ機能（AXFR / NOTIFY）

| 項目 | dnsmsg | 備考 |
|---|---|---|
| ゾーン表現 | `Zone` / `NewZone` / `ResourceRecordsToZone` / `RRSet` | ✅ AXFR応答の材料 |
| AXFR応答メッセージ | 利用者が `Message` を作成 → `WriteWireFormat` | ✅ 分割送信はDFWのネットワーク層 |
| NOTIFY送信 | `SendQuery` / `SendQueryWithTimeout` / `Exchange`（UDP/TCP, タイムアウト対応） | ⚠️ OPCODE=NOTIFY(4)の定数は無い（`QpcodeQuery`のみ）。DFWが `msg.OPCODE` に数値設定 |

**DFW実装が必要**: AXFRのTCP複数メッセージ送信、アクセス制御、NOTIFYの送信管理（コールバック/タイムアウト）。

### 動作確認用の低レベルインターフェース

| 項目 | dnsmsg | 備考 |
|---|---|---|
| 任意バイト列の組み立て | `WireFormat` の `AppendUInt8/16/32/48`・`AppendBytes`・`PutUint8/16/32`・`GetUInt*` | ✅ 壊れたヘッダ・不整合COUNT・余分バイト等 |
| TCP長さフィールド操作 | DFWが2オクテット長を書くため任意指定可（`PutUint16`等で生成） | ✅ |
| Message→WireFormat 利用者実行 | `WriteWireFormat` を公開、COUNTは自動計算しない | ✅ |
| 不正な圧縮ポインタ・長すぎるラベル | `WireFormat` 生プリミティブで手組み（`0xc000\|offset` 等）。`DomainName`/`Label`生成は長さ検証あり（`DOMAINNAME_MAX_LENGTH=255`）なので、超過はrawバイトで作る | ✅ 生成経路あり |
| ヘッダ・フラグ任意操作 | `Message` の公開フィールド、`FlippableRecords()` | ✅ |
| 異常変異（ボーナス） | `MessageMutations`/`RecordMutations`（flip-header-flag, set-opcode, set-rcode, set-question-type/class, set-ttl, flip-rdata-bit 等）、`Mutation`/`RecordMutation` | ✅ ファジング的な異常生成を既製提供 |
| DNSSEC異常応答 | 上記 + 署名関数の誤用（期限・keyTag改変）で構成 | ✅ |

### エラー応答のRCODE

| 要件 | dnsmsg定数 | 備考 |
|---|---|---|
| FORMERR | `RCodeFormatError` | ✅ |
| NOTIMP | `RCodeNotImplemented` | ✅ |
| SERVFAIL | `RCodeServerFailure` | ✅ |
| REFUSED | `RCodeRefused` | ✅ |
| NOERROR/NXDOMAIN | `RCodeNoError` / `RCodeNameError` | ✅ |
| NOTAUTH(9) | （定数なし） | ⚠️ DFWが数値設定 |
| BADVERS(16, EDNS拡張) | （定数なし） | ⚠️ EDNS拡張RCODE。DFWがOPTと併せて設定 |

---

## dnsmsgが提供しない（DFWで実装が必要）

* **ネットワーク層**: UDP/TCPのリスナ、accept/受信ループ、TCP接続管理（同時接続数・アイドルタイムアウト・1接続1クエリ・AXFR例外）、並行処理（goroutine/ワーカ、SO_REUSEPORT等の性能方針）。
* **正常応答の補助処理**: セクション長からのCOUNT算出、EDNSサイズ上限判定と**TC切り詰め**、既定エラー応答（FORMERR/NOTIMP/SERVFAIL/BADVERS）の組み立てと上書き機構。
* **運用層**: TSIG鍵ストア・DNSSEC鍵ストアの集合管理、AXFRアクセス制御、統計（counter/gauge・TCP同時接続数・ピーク）、定期ログ出力、Prometheus metrics（命名規約・接続元制限）、ログ出力（標準出力/エラー/SYSLOG）、クエリ/リプライログ、設定（プログラム内指定）、起動・停止（シグナル・systemd・graceful shutdown）。
* **NOTIFY/NOTAUTH/BADVERS等の一部定数**: 数値で設定（機能上の支障はない）。

## 未決定項目への示唆

* **対応アルゴリズム**: DNSSECは 5,7,8,10,13,14,15、TSIGはdnsmsgのテーブルに準拠するのが自然（DFW独自に狭める/広げる必要は薄い）。
* **RRSIG有効期間の既定**: dnsmsgは Inception=0→現在時刻、Expiration=0→無期限。DFWの既定もこれに合わせるか、明示的な既定（例: inception=now-1h, expiration=now+30d）を決める。
* **JSON/base64ログ**: dnsmsgの `MarshalJSON` / `WireFormat` をそのまま利用可能。
* **モジュールのGoバージョン**: dnsmsgは go 1.23.2。DFWを1.27にする場合でも依存可能。
