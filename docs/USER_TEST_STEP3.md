# USER TEST — .sbxstate/.sbxbase CLI往復とTier A復元

SandMan統合、Sandboxie設定からのFileRootPath取得、プロセス停止、RegHiveのアンロード確認は未実装です。この手順は使い捨てのテスト用ディレクトリでアーカイブ層とTier A復元プリミティブを検証します。実際のSandboxieボックスには適用しないでください。

## 基本アーカイブ試験

1. `docs/USER_TEST_STEP1.md`の手順でx64版をビルドし、CTestが通ることを確認します。
2. 使い捨ての入力ディレクトリに、テキストファイル、空ディレクトリ、`target.json`を含めて`.sbxstate`を作ります。
3. `verify`を実行し、エントリ数と未圧縮サイズが表示されることを確認します。
4. 新規の空いている出力先へ`extract`し、入力コピーと`<destination>\box`以下のファイル内容が一致することを確認します。
5. 既存ファイルを含む出力先を`extract`に指定し、拒否されることと既存内容が変わらないことを確認します。
6. 出力アーカイブのコピーを壊して`verify`し、検証エラーになることを確認します。パストラバーサルはCTestの合成アーカイブで確認します。
7. `.sbxbase`拡張子と`--baseline`を使って作成し、`verify`の種別表示がbaselineであることを確認します。

## Tier Aの安全な復元試験（テスト用ディレクトリのみ）

`restore-tier-a`はアーカイブ全体のSHA-256等を検証し、`box/`だけを所有者専用ステージへ展開して既存のテスト用フォルダと入れ替えます。`memory/`は適用せず、`target.json`に記録されたプロセスも起動しません。既存の復元先は同じ親フォルダに`.sbxbak-*`として残ります。Windowsではステージを非公開のまま原子的に公開した後、`SetNamedSecurityInfoW`で元ルートのDACL（保護・自動継承状態を含む）を適用し、継承可能なACEを復元済みの子にも伝播します。POSIXでは同じ順序で既存ルートのrwx権限を適用します。権限適用失敗は旧ボックスへロールバックし、失敗時のバックアップ／ステージ位置とcleanup errorを報告します。Windows x86/x64 CI [run 46457657450](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46457657450)では`D:PAI`のルート一致と子ACE継承を確認しましたが、実機・Sandboxie実ボックスの確認ではありません。ファイル単位のACL、POSIX所有者・グループ・ACL、代替データストリーム、ハードリンク、タイムスタンプ、属性はアーカイブに保存されません。

1. 使い捨ての親フォルダ内に`TestBox`を作り、`old-state.txt`へ`before`などの目印を書きます。別の使い捨てディレクトリから`.sbxstate`を作成してください。
2. 先にプロセス停止・ハイブ解放の確認フラグを省略し、次のコマンドが拒否され、`old-state.txt`が変わらないことを確認します。

   ```text
   SbxState restore-tier-a <archive.sbxstate> <temp-parent/TestBox>
   ```

3. 対象が使い捨てテストフォルダであることを再確認してから、明示的な適用フラグ付きで実行します。ここでの確認フラグは呼び出し元の申告であり、プログラムが実プロセス数やRegHive状態を検出した証明ではありません。

   ```text
   SbxState restore-tier-a <archive.sbxstate> <temp-parent/TestBox> --apply --confirm-processes-stopped --confirm-registry-unloaded
   ```

4. 成功後、表示されたバックアップ先に旧`old-state.txt`が残ること、新しい`TestBox`内のファイルがアーカイブと一致すること、既存内容をマージせず置き換えることを確認します。置換後のルートで有効なアクセス方針（Windows）またはrwx権限（POSIX）が置換前と同じであることも確認します。
5. メモリを含む`.sbxstate`から復元した場合は、`TestBox`直下に`memory/`が作られないこと、ターゲットEXEが起動しないことを確認します。
6. アーカイブ破損版を指定し、復元先と既存バックアップが変更されないことを確認します。復元先の親をシンボリックリンク／ジャンクション経由で指定した場合は拒否されることも確認します。
7. ログ`%LOCALAPPDATA%\SbxState\logs\sbxstate-cli.log`に開始・完了またはエラーとバックアップ先が記録されることを確認します。

## 実ボックスへ進める前の停止条件

この復元APIは、呼び出し元が全プロセス停止とRegHive/RegHive.LOG*アンロードを申告する必要がありますが、現状はその状態を独立に確認しません。Sandboxie設定の`FileRootPath`連携、実際のプロセス終了、ハイブアンロード待ち、直前バックアップ世代管理、復元後の通常起動、SandMan統合、Windows実機検証は未完了です。公開失敗・ロールバック失敗・cleanup失敗・アーカイブ差し替えの注入試験はLinuxコードレベルで追加しましたが、Windowsでは未確認です。Windows CI [run 46457657450](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46457657450)はDACL比較と子ACE継承を通過したものの、CI上のテストに限られます。したがって、CLIとAPIは**Tier A復元プロトタイプ**であり、実ボックスに適用しないでください。ファイル単位のACL等は保持されません。

## 報告テンプレート

```text
Windows version/build:
Sandboxie-Plus version (if installed):
CLI architecture:
CTest:
.sbxstate pack/verify/extract:
.sbxbase pack/verify:
Tier A test restore and automatic .sbxbak:
Corrupt archive and reparse-path refusal:
Log path and errors:
```
