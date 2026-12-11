# dnsmsg への機能追加要件

DFW の実装にあたり、依存ライブラリ [dnsmsg](https://github.com/sischkg/dnsmsg) に追加が必要な機能をまとめる。要件は [requirements.md](requirements.md)、DFW の設計は [api-design.md](api-design.md)、機能棚卸しは [dnsmsg-audit.md](dnsmsg-audit.md) を参照。

* 調査対象コミット: `49e68946f74fabac6e81b2fc7d1ccf7552bedc8c`（master, 棚卸し時と同一）
* モジュールパス: `github.com/sischkg/dnsmsg`

## 対応状況

> **すべて実装済み（dnsmsg `05aef83fd6de41bfebba1b3ee1d8e8873287a25f`, PR #1 "feat/edns-extended-rcode"）。**
> 本ドキュメントの必須・推奨の両項目が upstream で対応された。`go build ./...` 成功、関連テスト（専用の `extended_rcode_test.go` を含む）通過を確認済み（2026-12-11, Go 1.27.4）。
> DFW 実装時の留意点は各項目末尾の「実装状況」を参照。

## 要約

dnsmsg は DFW が必要とする DNS プロトコル処理の大部分を提供しており、追加要件は少ない。

| # | 内容 | 区分 | 状況 |
|---|------|------|------|
| 1 | EDNS 拡張 RCODE（12ビット RCODE）の表現 | **必須** | ✅ 実装済み |
| 2 | OPCODE・RCODE の名前付き定数の追加 | 推奨（数値で代用可能） | ✅ 実装済み |

---

## 1. EDNS 拡張 RCODE（12ビット RCODE）の表現 — 必須

### 背景・現状

DNS の RCODE は EDNS(0) により 12 ビットに拡張される（RFC 6891 §6.1.3）。下位 4 ビットはヘッダの RCODE に、上位 8 ビットは OPT RR の TTL フィールド（拡張 RCODE バイト）に格納される。

現状の dnsmsg は拡張 RCODE を**表現できない**。

* `RecordOPT` 構造体に拡張 RCODE 用のフィールドが無い（`Version` と `Flags` のみ）。
* 書き込み時: `record-opt.go` の `packedTTL()` は拡張 RCODE を常に 0 として書く。
  ```go
  // This package writes an extended RCODE of zero: Message.RCODE is eight
  // bits wide and cannot express the full twelve-bit response code, so a
  // response code such as BADVERS (16) is not representable.
  func (r RecordOPT) packedTTL() uint32 {
      return uint32(r.Version)<<16 | uint32(r.Flags)
  }
  ```
* 解析時: `dnsmsg.go` の `unpackOPTFields()` は拡張 RCODE を破棄する（「The extended RCODE is discarded」）。
* `Message.RCODE` は `uint8` で、上位 8 ビットを保持する場所が無い。

### なぜ必要か

DFW の要件（[requirements.md](requirements.md) の「EDNS0の処理」）は、未対応の EDNS バージョンを受信した場合に **BADVERS（RCODE 16）で応答する**ことを求める。BADVERS は RCODE 16 であり、下位 4 ビット = 0・上位 8 ビット = 1 を OPT RR に格納する必要があるが、現状では上位ビットが 0 固定のため BADVERS を表現できない。

これは異常応答テスト用の機能ではなく、**仕様に沿った通常の応答**であるため、クリーンな経路で表現できる必要がある。

### 回避策とその限界

DFW 側で `WriteWireFormat` 後のバイト列から OPT RR の TTL フィールドを探して上位バイトをパッチする、といった回避は理論上は可能だが、

* 通常経路の正常応答でバイト列を事後パッチするのは脆く誤りやすい、
* 圧縮・RDLENGTH 等との整合を自前で追う必要がある、

ため、仕様準拠の通常応答としては不適切。メッセージライブラリ側で表現できるのが望ましい。

### 提案 API

`RecordOPT` に拡張 RCODE 用フィールドを追加し、書き込み・解析で往復（round-trip）できるようにする。

```go
type RecordOPT struct {
    ExtendedRCODE uint8 // TTL 上位8ビット（12ビットRCODEの上位8ビット）。既定 0
    Version       uint8
    Flags         uint16
    Options       []EDNSOption
}

// packedTTL は拡張RCODEを含めて構成する
func (r RecordOPT) packedTTL() uint32 {
    return uint32(r.ExtendedRCODE)<<24 | uint32(r.Version)<<16 | uint32(r.Flags)
}
```

* 解析時（`unpackOPTFields`）も `ExtendedRCODE = uint8(rr.TTL >> 24)` を保持する。
* 12ビット RCODE の合成・分解は、ヘッダ `Message.RCODE`（下位4ビット）と `RecordOPT.ExtendedRCODE`（上位8ビット）の組で表す。補助として、12ビット値を受け取り両者へ振り分ける/読み出すヘルパ（例: `Message.SetExtendedRCODE(uint16)` / `Message.ExtendedRCODE() uint16`）があると DFW から扱いやすい（必須ではない）。

### 受け入れ条件

* OPT RR を含むメッセージで RCODE 16（BADVERS）を設定し、WireFormat へ変換 → 再解析して同じ拡張 RCODE が得られる（round-trip）。
* 既存の拡張 RCODE 0 のメッセージの挙動は変わらない（後方互換）。

### 実装状況 ✅

* `RecordOPT` に `ExtendedRCODE uint8` を追加。`packedTTL()` が `ExtendedRCODE<<24 | Version<<16 | Flags`、`unpackOPTFields()` が `rr.TTL >> 24` で復元（wire 往復対応）。
* 提案どおりヘルパ `Message.SetExtendedRCODE(uint16)` / `Message.ExtendedRCODE() uint16` を提供。12ビット RCODE をヘッダ（下位4bit）と OPT（上位8bit）へ分割/合成する。
* エラー処理: `code > 0x0fff` は拒否。16以上を OPT 無しで設定するとエラー（`SetEDNS0` を先に呼ぶよう案内）。
* JSON は `ExtendedRCODE == 0` のとき出力省略で後方互換。
* 受け入れ条件（BADVERS の wire 往復）を `extended_rcode_test.go` が網羅。
* **DFW 実装時の留意点**: `Message.SetExtendedRCODE`/`ExtendedRCODE` が内部で使う `optRecord()` は OPT を値型 `RecordOPT` のみ照合する（`*RecordOPT` は非対応）。`SetEDNS0` は値型で格納するため通常は問題ないが、DFW 側では OPT を値型 `RecordOPT` で統一して扱う。

---

## 2. OPCODE・RCODE の名前付き定数の追加 — 推奨

### 背景・現状

`Message.OPCODE` / `Message.RCODE` はいずれも `uint8` の公開フィールドで、DFW は任意の数値を直接設定できる。したがって以下は**機能上は代用可能**だが、可読性と誤り防止のため名前付き定数があると望ましい。

現状 dnsmsg が持つ定数:

* OPCODE: `QpcodeQuery`(0), `OpcodeIQuery`(1), `OpcodeStatus`(2) のみ。
* RCODE: `RCodeNoError`(0)〜`RCodeRefused`(5) のみ。

### DFW で数値設定している箇所

* **OPCODE NOTIFY (4)**: プライマリ機能の NOTIFY 送信で使用（[dnsmsg-audit.md](dnsmsg-audit.md) 参照）。
* **RCODE NOTAUTH (9)**: TSIG 検証失敗時の応答で使用。
* **拡張 RCODE BADVERS (16)**: 上記「1.」に対応（定数と拡張RCODE表現はセット）。

### 提案

以下の定数を追加する（最小限は NOTIFY と NOTAUTH、および BADVERS）。

```go
const (
    OpcodeNotify uint8 = 4 // RFC 1996
    OpcodeUpdate uint8 = 5 // RFC 2136（任意）
)

const (
    RCodeYXDomain uint8 = 6  // 任意
    RCodeYXRRSet  uint8 = 7  // 任意
    RCodeNXRRSet  uint8 = 8  // 任意
    RCodeNotAuth  uint8 = 9
    RCodeNotZone  uint8 = 10 // 任意
)

// 拡張RCODE（12ビット、OPT RR 併用）
const RCodeBadVers uint16 = 16 // RFC 6891
```

### 位置づけ

* 「1.」が実現されれば、BADVERS の表現自体は可能になる。本項の定数は利便性の向上であり、DFW は定数が無くても数値で実装を進められる。

### 実装状況 ✅

* `OpcodeNotify (4)` / `OpcodeUpdate (5)`、`RCodeYXDomain (6)` 〜 `RCodeNotZone (10)`（`RCodeNotAuth (9)` を含む）、拡張RCODE `RCodeBadVers (16)` を追加。
* 各定数の数値を固定するテスト（`TestOpcodeRcodeConstants`）も追加されている。

---

## 対応しない / 追加不要と判断した事項

* **ED448 (DNSSEC アルゴリズム 16)**: DFW でも対象外（[api-design.md](api-design.md#8-dnssec-詳細)）。追加不要。
* **トランスポート（UDP/TCP 送受信）**: DFW が自前で実装する方針のため、dnsmsg の送信機能（`SendQuery`/`Exchange` 等）は使わない。追加不要。
* **COUNT の自動算出**: `WriteWireFormat` は COUNT を構造体の値のまま書く仕様で、これは異常応答（意図的な不整合 COUNT）に好都合。正常応答の COUNT 設定は DFW 側の補助処理で行う。追加不要。
* **TSIG / DNSSEC アルゴリズム**: dnsmsg のサポート範囲（TSIG: HMAC-MD5/SHA1/224/256/384/512、DNSSEC: 5,7,8,10,13,14,15）を DFW の対応範囲とする。追加不要。

---

## DFW 実装中に発見した dnsmsg の不具合（要修正）

DNSSEC 署名ゾーンのサンプル実装（`examples/dnssec-nsec3`）で判明した事項。DFW 側では回避しているが、dnsmsg 本体の修正が望ましい。詳細な修正依頼は [dnsmsg-fix-request.md](dnsmsg-fix-request.md) を参照。

1. **NSEC3PARAM に型ビットマップが付く（RFC 5155 §4 違反）** — `RecordNSEC3PARAM` が `Types` フィールドを持ち、`AppendWireFormat` が型ビットマップを RDATA に追記する。NSEC3PARAM の RDATA は「ハッシュアルゴリズム・フラグ・反復回数・ソルト長・ソルト」のみで型ビットマップを持たない。このため `dig` 等のリゾルバが応答を不正パケット（FORMERR）として拒否する。
   - 回避策（サンプル側）: `NewRecordNSEC3PARAM(1,0,iterations,nil,nil)` で型なしの NSEC3PARAM を作り直し、再署名して公開（`authzone.fixNSEC3PARAM`）。
   - 推奨修正: `RecordNSEC3PARAM` から `Types` を廃し、`AppendWireFormat` で型ビットマップを書かない。`Zone.SignNSEC3` も `NewRecordNSEC3PARAM` へ型リストを渡さないようにする。

2. **`Zone.SignNSEC3` が NSEC3 レコードのオーナー名をハッシュ名にしない** — RFC 5155 では NSEC3 RR のオーナー名は「base32hex(ハッシュ値).ゾーン名」だが、`SignNSEC3` は元のオーナー名のまま NSEC3 RR を生成する。このため厳密な検証器での不在証明（NXDOMAIN/NODATA）が成立しない。サンプルの肯定応答（RRSIG 付き）は正しく検証できるが、不在証明は簡易版にとどめている。
   - 推奨修正: NSEC3 RR のオーナー名をハッシュ化した名前にする。

3. **NSEC3 の反復回数 0 を受け付けない** — `SignNSEC3` は `iterations == 0` をエラーにするが、RFC 9276 は 0 回を推奨する。サンプルでは暫定的に 1 を使用。
   - 推奨修正: `iterations == 0` を許可する。
