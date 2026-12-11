# dnsmsg 修正依頼

DFW の DNSSEC 署名ゾーンのサンプル実装（`examples/dnssec-nsec3`）の過程で、dnsmsg に 3 件の不具合を確認しました。本書はその修正依頼です。

> **対応状況: すべて修正済み ✅**（`v0.1.1-0.20261211211223-0d260c343ab4` で確認）。
> DFW 側の暫定回避コードは削除し、サンプルは NSEC3 の反復回数を RFC 9276 推奨の 0 に変更しました。`delv` による検証も NSEC/NSEC3 の肯定応答・DNSKEY ともに `; fully validated` を確認。付録に記載していた DNSKEY 自己署名検証の事象も解消しました。

- **報告時の対象バージョン**: `github.com/sischkg/dnsmsg` commit `05aef83fd6de`（擬似バージョン `v0.1.1-0.20261211154116-05aef83fd6de`）
- **修正確認バージョン**: commit `0d260c343ab4`（`v0.1.1-0.20261211211223-0d260c343ab4`）
- 行番号は報告時コミット時点のもの。

| # | 概要 | 重大度 | 影響 | 状況 |
|---|------|--------|------|------|
| 1 | NSEC3PARAM の RDATA に型ビットマップが付く | 高 | 応答が不正パケット化し、リゾルバが拒否（FORMERR） | ✅ 修正済み |
| 2 | NSEC3 レコードのオーナー名がハッシュ名でない | 高 | NSEC3 の不在証明が RFC 非準拠で検証不能 | ✅ 修正済み |
| 3 | NSEC3 署名で反復回数 0 を拒否 | 中 | RFC 9276 推奨の 0 回が使えない | ✅ 修正済み |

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

## 付録: delv による DNSKEY 自己署名検証 ✅ 解消

報告時は、`delv` の島（island of trust）検証で DNSKEY RRset の自己署名検証が
`validating example.com/DNSKEY: no valid signature found` となり信頼チェーンが成立しない事象を観測していた（キータグは RFC 4034 参照値・RRSIG と一致、署名も dnsmsg の検証器では有効、という切り分け済みの状態）。

**修正確認バージョンでは解消**。NSEC/NSEC3 いずれの署名ゾーンでも、`delv -a <anchor> +root=example.com` による肯定応答・DNSKEY の検証が `; fully validated` となることを確認した。

なお、不在証明（NXDOMAIN/NODATA）の完全な検証（NSEC3 のクロージャ／ワイルドカード証明）はサンプル側で生成していないため、負応答は `delv` では検証されない（これは DFW サンプルの簡易化であり dnsmsg の問題ではない）。
