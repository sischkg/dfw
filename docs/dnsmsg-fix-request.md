# dnsmsg 修正依頼

DFW の DNSSEC 署名ゾーンのサンプル実装（`examples/dnssec-nsec3`）の過程で、dnsmsg に 3 件の不具合を確認しました。本書はその修正依頼です。さらに、署名済みゾーンファイルのロード機能（`ZoneSet` / `ParseZone`）の検証で、`dnssec-signzone` のネイティブ出力を読めない相互運用の不具合を 2 件（#5・#6）確認しました。

> **対応状況: #1〜#4 すべて修正済み ✅**（#4 は `v0.1.1-0.20261212014850-60345e1a135a` で確認）。
> DFW 側の暫定回避コードは削除し、サンプルは NSEC3 の反復回数を RFC 9276 推奨の 0 に変更しました。`delv` による検証は、NSEC/NSEC3 いずれの署名ゾーンでも、肯定応答・DNSKEY が `; fully validated`、**不在証明（NXDOMAIN のクロージャ証明、NODATA）**が `; negative response, fully validated` を確認。付録に記載していた DNSKEY 自己署名検証の事象も解消しました。
>
> **#5・#6 は修正済み ✅**（`v0.1.1-0.20261212072922-fb35b5a68e02` で確認）。`dnssec-signzone` のネイティブ出力（折り返し base64 ＋ 14 桁日時）が `ZoneSet.LoadFile` / `ParseZone` でロードできることを確認（署名済み example.com ゾーン 25 RRset、apex の SOA/NS/DNSKEY/NSEC/RRSIG と www A+RRSIG を確認）。これにより署名済みゾーンのロードサンプル（`examples/loadzone-signed`）が実装可能になりました。

- **報告時の対象バージョン**: `github.com/sischkg/dnsmsg` commit `05aef83fd6de`（擬似バージョン `v0.1.1-0.20261211154116-05aef83fd6de`）
- **#1〜#3 修正確認バージョン**: commit `0d260c343ab4`（`v0.1.1-0.20261211211223-0d260c343ab4`）
- **#4 修正確認バージョン**: commit `60345e1a135a`（`v0.1.1-0.20261212014850-60345e1a135a`）
- 行番号は報告時コミット時点のもの。

| # | 概要 | 重大度 | 影響 | 状況 |
|---|------|--------|------|------|
| 1 | NSEC3PARAM の RDATA に型ビットマップが付く | 高 | 応答が不正パケット化し、リゾルバが拒否（FORMERR） | ✅ 修正済み |
| 2 | NSEC3 レコードのオーナー名がハッシュ名でない | 高 | NSEC3 の不在証明が RFC 非準拠で検証不能 | ✅ 修正済み |
| 3 | NSEC3 署名で反復回数 0 を拒否 | 中 | RFC 9276 推奨の 0 回が使えない | ✅ 修正済み |
| 4 | `TYPE_NSEC` の値が 32（正しくは 47） | 高 | NSEC がワイヤ上 NIMLOC(32) になり、NSEC 署名ゾーンの不在証明が検証不能 | ✅ 修正済み |
| 5 | `ParseZone` が `( )` 折り返しの base64 を結合しない | 高 | RRSIG/DNSKEY 等を含む署名済みゾーンファイルをロードできない | ✅ 修正済み |
| 6 | RRSIG の日時 `YYYYMMDDHHmmSS` 形式を拒否 | 中 | `dnssec-signzone` 既定出力の RRSIG をパースできない | ✅ 修正済み |

#5・#6 の報告時対象バージョン: `v0.1.1-0.20261212045311-4ecdc6deb43e`、修正確認バージョン: `v0.1.1-0.20261212072922-fb35b5a68e02`。

---

## 1. NSEC3PARAM の RDATA に型ビットマップが付く（RFC 5155 §4 違反）✅ 修正済み

> 修正確認: `RecordNSEC3PARAM` から `Types` が削除され、`AppendWireFormat` は Hash/Flags/Iterations/Salt のみを書く。`NewRecordNSEC3PARAM` は 4 引数（型リストなし）。`dig example.com NSEC3PARAM` が `1 0 0 -` を正しく返す。


### 概要
`RecordNSEC3PARAM` が型ビットマップ（`Types`）を保持し、ワイヤ化時に RDATA へ追記する。RFC 5155 §4 の NSEC3PARAM RDATA は「Hash Algorithm(1) / Flags(1) / Iterations(2) / Salt Length(1) / Salt」のみで、型ビットマップを持たない。

### 影響
NSEC3PARAM を含む応答（署名ゾーンのアペックスへの NSEC3PARAM クエリなど）が余分なビットマップを含み、`dig` などが不正パケットとして拒否する（実測で `;; Got bad packet: FORMERR`）。

### 原因箇所
- `record-nsec3param.go:28` — `RecordNSEC3PARAM.Types []ResourceType`
- `record-nsec3param.go:55-63` — `AppendWireFormat` が `appendTypeBitMaps(w, r.Types)`（:62）で型ビットマップを追記
- `record-nsec3param.go:128` — `NewRecordNSEC3PARAM(..., types []ResourceType)` が型を受け取る
- `zone.go:503` — `SignNSEC3` が `NewRecordNSEC3PARAM(hashAlgorithm, flags, iterations, salt, apexTypes)` とアペックスの型リストを渡している

### 再現
```go
z := dnsmsg.NewZone(mustName("example.com."), 3600)
// ... SOA/NS/A などを追加 ...
rrs, _ := z.SignNSEC3(signer, 15, keyTag, mustName("example.com."), inc, exp, 1, 0, 1, nil)
// rrs 中の NSEC3PARAM を WriteWireFormat すると RDATA 末尾に型ビットマップが入る
```

### 期待
NSEC3PARAM の RDATA は Hash/Flags/Iterations/Salt のみ（型ビットマップなし）。

### 修正案
- `RecordNSEC3PARAM` から `Types` を削除し、`AppendWireFormat`/`AppendCanonicalWireFormat` から `appendTypeBitMaps` 呼び出しを除去。
- `NewRecordNSEC3PARAM` のシグネチャから `types` を削除。
- `zone.go:503` の呼び出しを型リストなしに変更。
- 文字列・JSON の相互変換（`NewRecordNSEC3PARAMFromString` / `MarshalJSON` / `UnmarshalJSON`）からも型を除去。

### テスト案
NSEC3PARAM の RDATA 長が `4 + 1 + len(salt)` であること、ラウンドトリップ（ワイヤ→パース→ワイヤ）で一致することを確認。

---

## 2. NSEC3 レコードのオーナー名がハッシュ名でない（RFC 5155 違反）✅ 修正済み

> 修正確認: `SignNSEC3` が `nsec3OwnerName(hash, origin)`（base32hex, RFC 5155 §7.1）で NSEC3 RR と RRSIG のオーナー名を生成するようになった。


### 概要
RFC 5155 では NSEC3 RR のオーナー名は「`base32hex(ハッシュ値)` . ゾーン名」でなければならない。現状の `SignNSEC3` は元のオーナー名のまま NSEC3 RR を生成している。

### 影響
NSEC3 による不在証明（NXDOMAIN / NODATA）が RFC 準拠にならず、検証リゾルバが受理できない。肯定応答の RRSIG は正しく検証できるため、本不具合は不在証明にのみ影響する。

### 原因箇所
- `zone.go:471-477` — `nsec3RR.Name` に `entry.name`（元のオーナー名）を設定
- `zone.go:488` — 対応する RRSIG も `entry.name` をオーナーに設定

（ハッシュ値自体は `nsec3Hash` で計算済みで、`hashed[].hash` として保持されている。オーナー名への反映が抜けている。）

### 期待
NSEC3 RR（およびその RRSIG）のオーナー名は、計算済みハッシュ値を base32hex（小文字・パディングなし）でエンコードし、ゾーン名を付与した名前にする。RRSIG の署名対象もこのオーナー名で計算する。

### 修正案
`SignNSEC3` のループ内で、`entry.hash` を base32hex ラベル化した名前 `<b32hex(hash)>.<origin>` を作り、NSEC3 RR と署名対象 RRSet の `Name` に用いる。

### テスト案
生成された NSEC3 RR のオーナー名第1ラベルが、同じ名前の `nsec3Hash` を base32hex 化したものと一致することを確認。

---

## 3. NSEC3 署名で反復回数 0 を拒否（RFC 9276 非準拠）✅ 修正済み

> 修正確認: `iterations == 0` のエラー分岐が削除され、`SignNSEC3(..., 0, nil)` が成功する。サンプルは 0 回・ソルト空に変更済み。


### 概要
`SignNSEC3` は `iterations == 0` をエラーにするが、RFC 9276 は追加反復 0 回（イテレーション 0・ソルト空）を推奨している。

### 影響
RFC 9276 推奨設定で署名できない。DFW のサンプルでは暫定的に 1 を使用している。

### 原因箇所
- `zone.go:400-402` — `if iterations == 0 { return ... "NSEC3 iterations must be non-zero" }`

### 期待
`iterations == 0` を正常値として受理する（ハッシュ計算は H(0) をそのまま用いる。`nsec3Hash` は既に `iterations` 0/1 を同じ結果として扱う実装になっている）。

### 修正案
`zone.go:400-402` のエラー分岐を削除する。

### テスト案
`iterations = 0` で `SignNSEC3` が成功し、生成された NSEC3 / NSEC3PARAM の Iterations フィールドが 0 になることを確認。

---

## 4. `TYPE_NSEC` の値が 32（正しくは 47）✅ 修正済み

> 修正確認: `dnsmsg.go:92` が `TYPE_NSEC ResourceType = 47` に修正された。NSEC 署名ゾーン（`examples/dnssec-nsec`）の不在証明を `delv` で検証し、NXDOMAIN・NODATA（アペックス/非アペックス）いずれも `; negative response, fully validated` を確認。

### 概要
NSEC リソースレコードのタイプ番号は IANA 割り当てで **47**（RFC 4034）。しかし dnsmsg は `TYPE_NSEC = 32` と定義している。タイプ 32 は NIMLOC である。

### 影響
NSEC レコードがワイヤ上タイプ 32 として送出され、リゾルバは NSEC ではなく NIMLOC と解釈する。このため NSEC 署名ゾーンの不在証明（NODATA/NXDOMAIN）が検証できない（`delv` で `validating .../NIMLOC: no valid signature found` となり失敗）。NSEC の RRSIG も TypeCovered が 32 になるため、チェーンが成立しない。

NSEC3（タイプ 50）・NSEC3PARAM（タイプ 51）は正しいため影響を受けない（NSEC3 署名ゾーンの不在証明は `delv` で完全検証できる）。

### 原因箇所
- `dnsmsg.go:92` — `TYPE_NSEC ResourceType = 32`

### 期待
`TYPE_NSEC = 47`。

### 修正案
`dnsmsg.go:92` を `TYPE_NSEC ResourceType = 47` に修正する。あわせて、タイプ番号→名前の対応表や文字列変換に NSEC(47) が正しく含まれることを確認する。

### テスト案
`TYPE_NSEC == 47` を固定するテストを追加。NSEC レコードのワイヤ化→パースのラウンドトリップでタイプが保持されること、`delv` で NSEC 署名ゾーンの NXDOMAIN/NODATA が検証できることを確認。

### DFW 側の状況
NSEC サンプル（`examples/dnssec-nsec`）の不在証明ロジックは実装済みで、本修正により `delv` で NXDOMAIN・NODATA ともに完全検証できる。NSEC3 サンプル（`examples/dnssec-nsec3`）も同様に完全検証できる。

---

## 5. `ParseZone` が括弧折り返しの base64 を結合しない（署名済みゾーンを読めない）✅ 修正済み

> 修正確認（`v0.1.1-0.20261212072922-fb35b5a68e02`）: `( )` 折り返しの RRSIG/DNSKEY を含む `dnssec-signzone` 出力が `ParseZone` / `ZoneSet.LoadFile` でロードできる。

### 概要
`ParseZone` は `( )` による複数行 RDATA を 1 論理行に連結しますが、その際 base64 フィールド（RRSIG の署名、DNSKEY の公開鍵など）の**内部に空白が残ったまま**per-type パーサ（`NewRecordRRSIGFromString` 等）へ渡されます。これらのパーサは base64 フィールド中の空白を許容しないため、パースに失敗します。

`dnssec-signzone`（および一般的な署名ツール）は base64 を一定幅で折り返して出力するため、**署名済みゾーンファイルは必ずこの形**になります。結果として `ParseZone` / `ReadZoneFile` / `ZoneSet.LoadFile` で署名済みゾーンを読み込めません。

> 補足: dnsmsg 自身の `Zone.String()` は base64 を折り返さず 1 トークンで出力するため、**dnsmsg 内部の round-trip は成立**します。本件は `dnssec-signzone` 等の外部出力に対する相互運用の問題です。

### 影響
- `examples/loadzone-signed`（署名済みゾーンをそのままロードするサンプル）が実装できない。
- 一般に、BIND 等で署名したゾーンファイルを dnsmsg でロードできない。

### 再現
```
example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 3600
    3600 RRSIG SOA 15 2 3600 1797049085 1800073085 3283 example.com. (
        sBkTmoLKFKdurbsmkoDBZ43GTuZblIZireEO
        NyaoZhictbc9n51ghfNfRR4aX7oVrMeRrj3b
        zQXCxKzxy8GxCw== )
```
→ `line 2: invalid RRSIG record format "SOA 15 2 3600 ... example.com. sBkTmo... Nyao... zQXC..."`

同じ署名を 1 トークンに連結（`sBkTmo...zQXC...==`）すれば成功するため、原因は「連結後に base64 中の空白が残る」こと。

貼り付けて再現できる Go コード（dnsmsg リポジトリ内のテストとして）:
```go
func TestParseZoneWrappedBase64(t *testing.T) {
	origin, _ := NewDomainNameFromString("example.com.")
	const z = `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 3600
    3600 RRSIG SOA 15 2 3600 1797049085 1800073085 3283 example.com. (
        sBkTmoLKFKdurbsmkoDBZ43GTuZblIZireEO
        NyaoZhictbc9n51ghfNfRR4aX7oVrMeRrj3b
        zQXCxKzxy8GxCw== )
`
	if _, err := ParseZone(strings.NewReader(z), origin, 3600); err != nil {
		t.Fatalf("want success, got: %v", err) // 現状: invalid RRSIG record format
	}
}
```
（署名の base64 は内容の妥当性ではなく「空白で分割されている」ことが論点。1 行に連結した `sBkTmo...zQXCxKzxy8GxCw==` であれば現状でも成功する。）

### 期待
RFC 1035 §5.1 は `( )` 内で任意の空白・改行を許容します。base64/base32 で表現される RDATA フィールド（RRSIG 署名、DNSKEY/CDNSKEY 公開鍵、DS/CDS/TLSA の 16 進、NSEC3 の salt/hash など）は、フィールド内の空白を除去してからデコードすべきです。

### 修正案
`( )` 連結後、末尾の base64/16 進フィールドについては per-type パーサ側で空白を除去して 1 トークンに結合してからデコードする（または `ParseZone` 側で「最後の可変長フィールド」の空白を畳む）。少なくとも RRSIG・DNSKEY は必須。

### テスト案
`dnssec-signzone` 出力（または `( )` で折り返した RRSIG/DNSKEY）を `ParseZone` でロードし、ワイヤ化して元の RDATA と一致することを確認。

---

## 6. RRSIG の inception/expiration が `YYYYMMDDHHmmSS` 形式だと拒否される ✅ 修正済み

> 修正確認（`v0.1.1-0.20261212072922-fb35b5a68e02`）: 14 桁日時形式が受理され、エポック秒形式と同一の inception/expiration になることを確認（`20270116041805` → `1800073085`）。

### 概要
RRSIG の Signature Inception / Expiration は、RFC 4034 §3.2 で **`YYYYMMDDHHmmSS`（14 桁）形式**または**エポック秒の 10 進整数**のいずれでも表記できると定められています。しかし `NewRecordRRSIGFromString` は整数（エポック秒）のみを受け付け、14 桁形式を拒否します。`dnssec-signzone` は既定で 14 桁形式を出力します。

### 影響
`dnssec-signzone` 既定出力の RRSIG をパースできない（#5 を解消しても本件単独で失敗する）。

### 再現
```
... RRSIG SOA 15 2 3600 20270116041805 20261212041805 3283 example.com. <sig>
```
→ `line N: invalid expiration "20270116041805"`

（同じレコードで日時をエポック秒 `1800073085` / `1797049085` にすれば成功する。）

貼り付けて再現できる Go コード（dnsmsg リポジトリ内のテストとして）:
```go
func TestParseRRSIGDateForm(t *testing.T) {
	// 14 桁の日時形式（dnssec-signzone 既定）。base64 は 1 行に連結済みなので
	// #5 の影響は受けず、日時形式だけを検証できる。
	const rrsig = "SOA 15 2 3600 20270116041805 20261212041805 3283 example.com. " +
		"sBkTmoLKFKdurbsmkoDBZ43GTuZblIZireEONyaoZhictbc9n51ghfNfRR4aX7oVrMeRrj3bzQXCxKzxy8GxCw=="
	if _, err := NewRecordRRSIGFromString(rrsig); err != nil {
		t.Fatalf("want success, got: %v", err) // 現状: invalid expiration "20270116041805"
	}
}
```
`20270116041805` は UTC で `2027-01-16 04:18:05`（= エポック秒 `1800073085`）。

### 期待
RFC 4034 §3.2 の両形式を受理する。`YYYYMMDDHHmmSS`（UTC）はエポック秒へ変換して格納。

### 修正案
`NewRecordRRSIGFromString` の inception/expiration パースで、14 桁かつ数値なら `time.Parse("20060102150405", ...)`（UTC）で解釈、それ以外は従来どおり整数エポック秒として解釈する。

### テスト案
両形式が同一のワイヤ値になることを確認。`dnssec-signzone` 出力の RRSIG を `ParseZone` でロードできることを確認。

---

## 付録: delv による DNSKEY 自己署名検証 ✅ 解消

報告時は、`delv` の島（island of trust）検証で DNSKEY RRset の自己署名検証が
`validating example.com/DNSKEY: no valid signature found` となり信頼チェーンが成立しない事象を観測していた（キータグは RFC 4034 参照値・RRSIG と一致、署名も dnsmsg の検証器では有効、という切り分け済みの状態）。

**修正確認バージョンでは解消**。NSEC/NSEC3 いずれの署名ゾーンでも、`delv -a <anchor> +root=example.com` による肯定応答・DNSKEY の検証が `; fully validated` となることを確認した。

NSEC・NSEC3 いずれの不在証明（NXDOMAIN のクロージャ証明・NODATA）もサンプル側で完全実装し、`delv` で `; negative response, fully validated` を確認済み（NSEC は #4 の修正後）。
