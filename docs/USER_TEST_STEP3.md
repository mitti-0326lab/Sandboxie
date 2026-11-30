# USER TEST — .sbxstate/.sbxbase CLI往復確認

SandMan統合とSandboxieサービス連携は未実装です。このテストはC++アーカイブ層だけを検証します。実際のboxの終了・RegHiveアンロード・置き換えは自動化されていません。

## テスト

1. `docs/USER_TEST_STEP1.md`の手順でx64版をビルドし、CTestが通ることを確認します。
2. 使い捨てのディレクトリを用意し、テキストファイル、空ディレクトリ、`target.json`を含めて`.sbxstate`を作ります。
3. `verify`を実行し、エントリ数と未圧縮サイズが表示されることを確認します。
4. 新規の空いている出力先へ`extract`し、入力コピーと`<destination>\box`以下のファイル内容が一致することを確認します。
5. 既存ファイルを含む出力先を指定し、拒否されることと既存内容が変わらないことを確認します。
6. 出力アーカイブのコピーを壊して`verify`し、検証エラーになることを確認します。パストラバーサルはCTestの合成アーカイブで確認します。
7. `.sbxbase`拡張子と`--baseline`を使って作成し、`verify`の種別表示がbaselineであることを確認します。

## 実ボックスへ進める前の停止条件

本実装では、アーカイブを実際の`FileRootPath`へ適用する手順はありません。`RegHive`のアンロード確認、直前状態の`.sbxbak`保存、ファイル／レジストリrootの差し替え、失敗時ロールバックが揃い、Windows実機で検証されるまでは実ボックスへの適用をしないでください。

## 報告テンプレート

```text
Windows version/build:
Sandboxie-Plus version:
CLI architecture:
CTest:
.sbxstate pack/verify/extract:
.sbxbase pack/verify:
Corruption/path traversal test:
Existing-destination protection:
Log path and errors:
```
