# dnsmsg 機能追加要望

DFW のサンプル実装（特に `examples/internal/authzone` の DNSSEC 不在証明）で dnsmsg に自前実装を書かざるを得なかった処理と、DFW に追加予定の機能（ゾーンファイルのロード）を実装するにあたり dnsmsg 側に置くのが健全と考えられる機能をまとめます。いずれも DNS メッセージ／名前／DNSSEC／ゾーンデータを扱う dnsmsg に置くのが自然な機能です。

- 本書は **機能追加** の要望です。既存機能の不具合は [dnsmsg-fix-request.md](dnsmsg-fix-request.md)（#1〜#4、対応済み）を参照してください。

> **対応状況: #1〜#6 すべて実装済み ✅**（#1〜#4 は `v0.1.1-0.20261212025114-7f48b94ada6a`、#5 は `v0.1.1-0.20261212032953-a5140029cd73`、#6 は `v0.1.1-0.20261212045311-4ecdc6deb43e` で確認）。

- シグネチャは各確認版時点のもの。

## 優先度まとめ

| # | 要望 | 優先度 | 根拠（サンプルでの自前実装） | 状況 |
|---|------|--------|------------------------------|------|
| 1 | NSEC3 名前ハッシュの公開関数 | 高 | `authzone.go` の `hashName`（SHA-1＋salt＋iterations を手書き） | ✅ 実装済み |
| 2 | NSEC3 オーナー名の base32hex エンコード／デコード | 高 | `nsec3HexEncoding`（base32hex）と `NextHashedName` のデコード | ✅ 実装済み |
| 3 | サブドメイン（ゾーン包含）判定の述語 | 中 | `inZone` / `closestEncloser` のラベル操作 | ✅ 実装済み |
| 4 | ワイルドカード名の生成ヘルパー | 低 | `wildcard`（`*.` 付与） | ✅ 実装済み |
| 5 | NSEC/NSEC3 の match/cover 判定 | 中 | `nsecCover` / `nsec3Match` / `nsec3Cover` | ✅ 実装済み |
| 6 | ゾーンファイル（マスターファイル形式）のパース | 高 | DFW のゾーンロード機能で必要。`Zone.String()` の逆処理が未提供 | ✅ 実装済み |

---

## 1. NSEC3 名前ハッシュの公開関数（優先度: 高）✅ 実装済み

> 実装確認: `func NSEC3Hash(name DomainName, hashAlgorithm uint8, iterations uint16, salt []byte) ([]byte, error)` が追加された。`Zone.SignNSEC3` と同一の計算（RFC 5155 §5、canonical wire ‖ salt を iterations 回）を公開。

### 概要
NSEC3 の不在証明では、**応答時にクエリ名・closest encloser・next closer・ワイルドカードのハッシュ値**を計算する必要があります。dnsmsg は `Zone.SignNSEC3` の内部でハッシュを計算していますが、単一名をハッシュする関数が公開されていません。このためサンプルでは RFC 5155 §5 のハッシュ（`SHA-1(名前のcanonical wire ‖ salt)` を `iterations` 回）を手書きしました。

```go
// authzone.go: 自前実装
func (z *Zone) hashName(name dnsmsg.DomainName) []byte {
	wire := name.CanonicalWireFormat()
	h := sha1.New()
	h.Write(wire)
	h.Write(z.nsec3Salt)
	digest := h.Sum(nil)
	for i := uint16(1); i < z.nsec3Iter; i++ {
		h = sha1.New()
		h.Write(digest)
		h.Write(z.nsec3Salt)
		digest = h.Sum(nil)
	}
	return digest
}
```

### 望む API（案）
```go
// NSEC3Hash は name を RFC 5155 §5 に従ってハッシュした生のダイジェストを返す。
func NSEC3Hash(name DomainName, hashAlgorithm uint8, iterations uint16, salt []byte) ([]byte, error)
```
`Zone.SignNSEC3` が内部で使っている計算をそのまま公開するだけで実現できるはずです。`hashAlgorithm` 不正時はエラー。

### 効果
不在証明の「ハッシュ計算」を利用者が再実装する必要がなくなり、署名側（`SignNSEC3`）と検証／応答側で同一コードを共有できます。

---

## 2. NSEC3 オーナー名の base32hex エンコード／デコード（優先度: 高）✅ 実装済み

> 実装確認: `func NSEC3OwnerName(hash []byte, origin DomainName) (DomainName, error)` と逆変換 `func NSEC3HashFromOwnerName(owner DomainName) ([]byte, error)` が追加された。`Zone.SignNSEC3` が書くオーナー名と完全一致し、`NextHashedName`（生ハッシュ）との相互変換ができる。

### 概要
NSEC3 RR のオーナー名第 1 ラベルは、ハッシュ値を base32hex（RFC 4648 §7、小文字・パディングなし）でエンコードしたものです（RFC 5155 §7.1）。また `NextHashedName` フィールドは**生のハッシュ値**なので、チェーンを扱うにはハッシュ ↔ ラベルの相互変換が要ります。サンプルでは自前で変換しました。

```go
// authzone.go: 自前実装
var nsec3HexEncoding = base32.HexEncoding.WithPadding(base32.NoPadding)
// オーナーラベル → ハッシュ:
//   nsec3HexEncoding.DecodeString(strings.ToUpper(label))
```

### 望む API（案）
```go
// NSEC3OwnerName は hash を base32hex ラベル化し、origin を付けたオーナー名を返す。
func NSEC3OwnerName(hash []byte, origin DomainName) DomainName

// NSEC3HashFromOwnerName はオーナー名の第 1 ラベルを復号して生ハッシュを返す。
func NSEC3HashFromOwnerName(owner DomainName) ([]byte, error)
```
#1 と組で提供されると、`SignNSEC3` が生成するオーナー名と完全に一致した形で利用者がチェーンを構築・照合できます。

---

## 3. サブドメイン（ゾーン包含）判定の述語（優先度: 中）✅ 実装済み

> 実装確認: `func (d DomainName) IsSubdomainOf(ancestor DomainName) bool` が追加された（ラベル単位・大小文字無視。自身とルートも真）。`inZone` は不要になる。

### 概要
「ある名前が別の名前の配下か」「クエリ名の closest encloser（ゾーン内に存在する最長の祖先）」を求める処理を手書きしました。`ParentDomainNames` と `Equal` で組み立てられるものの、ラベル文字列の分割・接尾辞比較を自前で書く必要がありました。

```go
// authzone.go: 自前実装
func inZone(name, origin string) bool { /* 接尾辞とラベル境界の判定 */ }
func (z *Zone) closestEncloser(qname dnsmsg.DomainName) (ce, nextCloser dnsmsg.DomainName, ok bool) {
	labels := strings.Split(strings.TrimSuffix(lower(qname.String()), "."), ".")
	// ...
}
```

### 望む API（案）
```go
// IsSubdomainOf は d が ancestor と等しい、またはその真の子孫かを返す（大小文字無視）。
func (d DomainName) IsSubdomainOf(ancestor DomainName) bool
```
これがあれば `inZone` は不要になり、`closestEncloser` も `ParentDomainNames` と組み合わせて簡潔に書けます。

> 補足: `DomainName.Equal`（大小文字無視）、`ParentDomainNames`、`CompareCanonicalOrder`、`CanonicalWireFormat` は既にあり有用でした（下記「既存で十分だった機能」参照）。本要望はそれらを前提に、述語を 1 つ足すだけの小さな追加です。

---

## 4. ワイルドカード名の生成ヘルパー（優先度: 低）✅ 実装済み

> 実装確認: `func (d DomainName) WildcardName() (DomainName, error)` が追加された（`*.d`、RFC 4592。長さ超過時はエラー）。

### 概要
不在証明では `*.<closest encloser>` を頻繁に作ります。サンプルでは先頭に `*` ラベルを足す関数を書きました。

```go
// authzone.go: 自前実装
func wildcard(name dnsmsg.DomainName) dnsmsg.DomainName { /* "*" ラベルを前置 */ }
```

### 望む API（案）
```go
// WildcardName は d の直下のワイルドカード名 "*.d" を返す。
func (d DomainName) WildcardName() DomainName
```
`AppendLabel` があるため軽微ですが、ワイルドカード不在証明の定型なので直接あると明確です。

---

## 5. NSEC/NSEC3 の match / cover 判定（優先度: 要検討 → 実装）✅ 実装済み

> 実装確認: dnsmsg に record レベルと zone レベルの両方で追加された（`v0.1.1-0.20261212032953-a5140029cd73`）。置き場所は dnsmsg に決着。
>
> record レベル（単体 RR の判定）:
> ```go
> func (r RecordNSEC) Covers(owner, name DomainName) bool
> func (r RecordNSEC) HasType(t ResourceType) bool
> func (r RecordNSEC3) Covers(owner, name DomainName) (bool, error)
> func (r RecordNSEC3) CoversHash(ownerHash, qnameHash []byte) bool
> func (r RecordNSEC3) Matches(owner, name DomainName) (bool, error)
> func (r RecordNSEC3) MatchesHash(ownerHash, qnameHash []byte) bool
> func (r RecordNSEC3) HasType(t ResourceType) bool
> ```
> zone レベル（署名済みゾーンのチェーン探索。要望時の案どおり `Zone` を受け取る形）:
> ```go
> func (z Zone) NSEC3Match(qnameHash []byte, iterations uint16, salt []byte) (owner DomainName, ok bool)
> func (z Zone) NSEC3Cover(qnameHash []byte, iterations uint16, salt []byte) (owner DomainName, nextHash []byte, ok bool)
> ```
> いずれもラップアラウンドを処理。サンプルの `nsecCover`（→ `RecordNSEC.Covers`）、`nsec3Match`（→ `Zone.NSEC3Match` / `RecordNSEC3.MatchesHash`）、`nsec3Cover`（→ `Zone.NSEC3Cover` / `RecordNSEC3.CoversHash`）はこれらで置き換えられる。

### 概要
不在証明の中核である「名前に一致する NSEC/NSEC3」「区間が名前（ハッシュ）を網羅する NSEC3（ラップアラウンド含む）」の判定を手書きしていました（`nsecCover` / `nsec3Match` / `nsec3Cover`）。

### 位置づけ（当初の検討）
これは単なるメッセージ操作ではなく「ソート済みオーナー集合／NSEC3 チェーン」というサーバ側の状態を前提とします。dnsmsg に入れるか DFW 側に入れるか設計判断が必要、としていました。結果として **dnsmsg に、単体 RR 用（record メソッド）と署名済みゾーン用（`Zone` メソッド）の両レベルで実装**されました。NSEC3 チェーン探索は要望時の案（`Zone` を受け取る形）どおりです。

---

## 6. ゾーンファイル（マスターファイル形式）のパース（優先度: 高）✅ 実装済み

> 実装確認（`v0.1.1-0.20261212045311-4ecdc6deb43e`）: `zonefile.go` に以下が追加された。要望の `Load`/`LoadFile` は `ParseZone`/`ReadZoneFile` という名前で実装（`io.Reader` ベースと path ベースの分離、という設計はそのまま）。
> ```go
> func ParseZone(r io.Reader, origin DomainName, defaultTTL uint32) (Zone, error)
> func ReadZoneFile(path string, origin DomainName, defaultTTL uint32) (Zone, error)
> func NewZone(origin DomainName, defaultTTL uint32) Zone // 空ゾーン構築も追加
> ```
> 返る `Zone` の `Origin`/`DefaultTTL` は先頭レコード時点で有効な値（先頭の `$ORIGIN`/`$TTL` が apex origin／既定 TTL になる）。
>
> **検証済み**（本リポジトリで独立テストを実行）: v1 スコープの構文——`;` コメント・空行、`$ORIGIN`/`$TTL`、`@`、相対名の origin 補完、オーナー名継承（行頭空白）、`[owner] [TTL] [class] <type>` と `[owner] [class] [TTL] …` の両順序、括弧による複数行 RDATA（SOA）、TXT の複数 character-string、TTL 単位サフィックス（`1h`）、RFC 3597 汎用表記（`\# len hex`）——が期待通り動作し、`Zone.String()` → `ParseZone` の round-trip も成立。文書化された制限（`$INCLUDE` はエラー、`$GENERATE` は未対応、複合 TTL `1w12h` はエラー、RDATA 内のドメイン名は絶対名扱い＝末尾ドット必須）も確認。
>
> **v2 送り（未実装・妥当）**: `$GENERATE`。当初の方針どおり後続バージョン。

### 概要
DFW にゾーンファイルのロード機能を追加したい。ゾーンファイル（RFC 1035 のマスターファイル形式）のパーサを **dnsmsg に実装する**のが健全と考えます。

> この項目はサンプルの自前実装ではなく、DFW に追加予定の機能に伴う要望です。パーサの置き場所（dnsmsg か DFW か）を検討した結論として dnsmsg を推奨します。

### なぜ dnsmsg が自然か
1. **マスターファイル形式は DNS データの presentation 表現**であり、ワイヤ形式・presentation 形式と同じ RFC 1035 が定義する dnsmsg の責務そのもの。dnsmsg は既に各 RR の presentation パーサ（`NewRecordXXXFromString`）・`DomainName`・エスケープ・正準形を持つ。
2. **round-trip の非対称**: dnsmsg には `Zone.String()`（ゾーン→テキスト）が既にあるが、その逆（テキスト→`Zone`）がない。パーサはこの穴を埋めるもので、`Zone.String()` の隣に置くのが最も据わりが良い。
3. **必要な材料がすべて dnsmsg 内部にある**: `$ORIGIN`/`$TTL`/`@`/相対名補完/`\DDD` エスケープ/各 RR の RDATA 文法は、いずれも dnsmsg の `DomainName`・`Label`・`NewRecordXXXFromString` の操作。DFW 側に置くとこれらを呼び直し、名前・エスケープ処理を部分的に再実装することになる。
4. **再利用性**: ゾーンファイル読み込みは権威サーバ作者に限らず、ツール・テストフィクスチャ・署名・リゾルバなど dnsmsg 利用者全般に有用。DFW に閉じ込めると非 DFW 利用者が使えない。

### 望む API（案）
```go
// Load は r からマスターファイル形式を読み、Zone を返す。ファイル内の
// $ORIGIN/$TTL があればそれを優先し、なければ引数を既定に使う。
func Load(r io.Reader, origin DomainName, defaultTTL uint32) (Zone, error)

// LoadFile はパスからロードする（$INCLUDE を相対パスで解決できる）。
func LoadFile(path string, origin DomainName, defaultTTL uint32) (Zone, error)
```

- `$INCLUDE` はファイルシステムに触れるため、`Load`（`io.Reader` ベース、`$INCLUDE` 解決はオープナ注入または非対応）と `LoadFile`（パスから解決）を分けると、dnsmsg をファイルシステムに直結させずに済む。

### v1 のスコープ（BIND / NSD 共通）
BIND と NSD のゾーンファイルは同じ RFC 1035 マスターファイル形式なので、1 つのパーサで両方を読める。v1 は共通構文に絞る:

- `;` コメント・空行
- ディレクティブ: `$ORIGIN`、`$TTL`、`$INCLUDE`（オプションの origin 付き）
- `@`（現在の origin）、相対名の origin 補完、FQDN 判定
- オーナー名の省略（行頭空白 → 直前のオーナーを継承）
- フィールド順の揺れ: `[owner] [TTL] [class] <type> <rdata>` と `[owner] [class] [TTL] …` の双方
- TTL 省略時は `$TTL` の既定値／継承
- 括弧 `( )` による複数行 RDATA（SOA・RRSIG・DNSKEY で必須）
- TXT のダブルクォート文字列とエスケープ、名前中の `\` / `\DDD`
- TTL 単位サフィックス（`s/m/h/d/w`）
- 型名 → `NewRecordXXXFromString` へのディスパッチ、結果を `ResourceRecordsToZone` で `Zone` 化

### v2 送り
- `$GENERATE`（BIND 拡張。lhs/rhs のレンジと `${offset,width,base}` 修飾）。最も複雑で必須度が低いため後続バージョンで追加。

### DFW 側の扱い
DFW には「ファイルを読んでハンドラのゾーン表に載せる」薄い便利層だけを置き、実体は dnsmsg の `Load`/`LoadFile` に委譲する。コア API は薄いまま保つ。

---

## 既存で十分だった機能（追加不要）

サンプル実装にあたり必要になり、**dnsmsg に既にあって有用だった**ものです（重複追加を避けるため記載）。

- `DomainName.Equal` — ラベル単位の大小文字無視比較。
- `DomainName.CanonicalDomainName` / `CanonicalWireFormat` / `CompareCanonicalOrder` — 正準形と正準順序比較（NSEC の cover 判定に使用）。
- `DomainName.ParentDomainNames` — 自身＋祖先を最長一致順で列挙（closest encloser 探索に有用）。
- `Zone.FindRRSet` / `AddRRSet` / `RemoveRRSet` / `ResourceRecordsToZone` — ゾーンの RRset 管理。
- `Message.SetEDNS0` — 応答への OPT 付与。
- `EDNS0FlagDO`（`record-opt.go:218`、`uint16 = 0x8000`）— DNSSEC OK ビットの定数。サンプルの `ednsFlags` が `0x8000` を直書きしていたが、これを使えば不要（サンプル側の整理対象）。
- `RecordNSEC3` / `RecordNSEC3PARAM` と `SignNSEC3` — NSEC3 の署名（#1〜#4 の修正後は RFC 準拠）。

> ※ サンプルには `lower`（文字列小文字化比較）など、`DomainName.Equal` で置き換え可能な自前ヘルパーも残っています。これは dnsmsg の不足ではなく DFW サンプル側の整理対象です。

---

関連: [dnsmsg 機能棚卸し](dnsmsg-audit.md) / [dnsmsg 追加要件](dnsmsg-requirements.md) / [dnsmsg 修正依頼](dnsmsg-fix-request.md)
