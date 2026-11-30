# SbxState — Tier Aアーカイブ基盤（開発プレビュー）

## いま使えるもの

`SbxState`は、Sandboxieに依存しないC++17のアーカイブ基盤です。停止済みのボックス内容をZstandard圧縮された`.sbxstate`として保存し、SHA-256と形式を検証してから、**新規の空き先**へ展開できます。ベースライン用の`.sbxbase`も同じコンテナで作れます。

現在の実装はCLIのみです。Sandboxieのプロセスを終了したり、`RegHive`のアンロードを待ったり、実際のボックスへファイルを戻したりはしません。既存のボックスを置き換える機能ではありません。動作確認には、必ずコピーしたテスト用フォルダーを使ってください。

## ビルド

WindowsではVisual StudioのC++ツールチェーンとCMake/Ninjaを用意し、開発者コマンドプロンプトから実行します。Zstandard 1.5.7のソースはCMake FetchContentで取得します。

```powershell
cmake -S sbxstate -B build/sbxstate -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/sbxstate --config Release
ctest --test-dir build/sbxstate -C Release --output-on-failure
```

Linuxでのローカル検証にはCMake、Ninja、OpenSSL開発ヘッダー、libzstdが必要です。

```sh
cmake -S sbxstate -B build/sbxstate -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/sbxstate
ctest --test-dir build/sbxstate --output-on-failure
```

Linux ReleaseビルドとCTest（1/1）は通過済みです。Windows x64/x86のConfigure、ビルド、CTestに加え、CLIでのpack→verify→extract往復も[GitHub Actions run 46417618016](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46417618016)で成功しました。これはWindowsランナー上でのアーカイブ基盤のビルド・テスト結果であり、Sandboxie-Plus実機やSandManとの統合動作を確認したものではありません。

## CLI

```text
SbxState pack <box-dir> <output.sbxstate|output.sbxbase> [--baseline] [--box-name NAME] [--app-name NAME] [--target-json FILE]
SbxState verify <archive>
SbxState extract <archive> <new-destination-dir>
```

`pack`は入力フォルダーを`box/`配下へ格納し、`manifest.json`と`target.json`を付けます。`--target-json`にはEXE、引数、作業ディレクトリ、環境変数などのJSONを指定できます。`--baseline`を使う場合は`.sbxbase`として作成します。

`verify`はZstandardフレーム、コンテナ版数、全エントリのSHA-256、manifest JSON構造、`target.json`のJSON構文、実エントリ一覧を検証します。packとverifyはmanifestとtargetを含めて合計非圧縮サイズを制限します。`extract`は所有者専用の一時ディレクトリ（POSIX 0700／Windows保護ACL）に排他的・no-followで展開し、検証成功後にだけ新規出力先へ原子的に移します。既存の出力先を上書きすることはありません。実行ログはWindowsでは`%LOCALAPPDATA%\SbxState\logs\sbxstate-cli.log`、Linuxでは`~/.local/state/sbxstate/logs/sbxstate-cli.log`に追記します。

## 安全上の注意

実ボックスから保存する前に、Sandboxieの既存操作でボックス内プロセスを終了し、サービスがレジストリハイブをアンロードしたことを確認してください。このCLIはその状態を確認できません。ライブの`RegHive`や使用中のファイルを直接パックしないでください。packはファイルシステムsnapshotではないため、処理中に他プロセスが入力フォルダーを書き換えない状態にしてください。

展開結果はアーカイブのレイアウト全体（`manifest.json`、`target.json`、`box/`）です。既存の`FileRootPath`へ上書きコピーしないでください。実際の復元は未実装です。CLIはパストラバーサル、Windows禁止名・ASCII/Unicode大小文字衝突、symlink/reparse point、不可能なファイル階層を拒否し、サイズ・件数に上限を設けていますが、アーカイブ対象ファイルのACL・NTFS代替データストリーム・ハードリンク・タイムスタンプは保持しません。

## 未実装・次のゲート

SandManの右クリックUI、プロセス追跡、box内Agent、実ボックス復元、ベースライン巻き戻し、Registry Only初期化、直前バックアップ、`.sbxbak`世代管理は未実装です。Windows向けASLR計測ツールとT1/T2/T3テスト対象は追加しましたが、実機の20回測定は未実施です。メモリ・スレッド・ハンドル復元も未実装で、G1〜G4は未検証です。メモリ復元が成立するまではTier Aのコピー・検証・安全な新規展開だけを対象にします。

作業根拠は[実装調査](ANALYSIS.md)、判断・未検証事項は[DECISIONS.md](DECISIONS.md)、Windowsでの手動手順は[Step 1](USER_TEST_STEP1.md)と[ASLRスパイク](USER_TEST_STEP2_SPIKE.md)を参照してください。上流の公式リリースは[Sandboxie-PlusのGitHub Releases](https://github.com/sandboxie-plus/Sandboxie/releases)で確認できます。
