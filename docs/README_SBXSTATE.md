# SbxState — Tier Aアーカイブ＋メモリ取得試作（開発プレビュー）

## いま使えるもの

`SbxState`は、Sandboxieに依存しないC++17のアーカイブ基盤です。停止済みのテスト用ボックス内容をZstandard圧縮された`.sbxstate`として保存し、SHA-256と形式を検証してから、**新規の空き先**へ展開できます。ベースライン用の`.sbxbase`も同じコンテナで作れます。Windowsには、同一ユーザー・同一セッションの指定プロセスからコミット済み`MEM_PRIVATE`領域の内容を保存し、予約`MEM_PRIVATE`と`MEM_MAPPED`は分類情報のみ、`MEM_IMAGE`は分類情報に加えてモジュールパス・PEタイムスタンプ・SizeOfImageをメタデータに記録する初期試作を追加しました。これらはメモリ取得・保管のみで、実行状態の復元機能ではありません。

現在の実装はCLIのみです。Sandboxieのプロセスを終了したり、`RegHive`のアンロードを待ったり、実際のボックスへファイルを戻したりはしません。既存のボックスを置き換える機能ではありません。メモリ取得はプロセスを一時停止してページを読み取るため、機密情報を含む可能性があり、取得後の復元もできません。使用する場合は、まず合成データだけを使うテスト対象を利用してください。動作確認には、必ずコピーしたテスト用フォルダーを使ってください。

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

Linux ReleaseビルドとCTest（1/1）、合成メモリデータのCLI pack→verify→extract往復は通過済みです。Windows x86/x64のConfigure、Build、CTest、Probe自己試験、CLI smoke testは[最新のGitHub Actions run 46438612850](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46438612850)で成功しました。このrunは領域分類に加え、`MEM_IMAGE`のモジュールパス・PEタイムスタンプ・SizeOfImageの記録も検査します。ASLR JSON v2の全モジュール一覧検証は[run 46436169680](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46436169680)でx86/x64双方成功済みです。x64 CIではT1子プロセスの既知メモリマーカー、PAGE_NOACCESS未読ページの正確なoffset/size、上限エラー時の後始末、取得データを含む`.sbxstate`往復を検証しています。x86 CIはx64 Windows上でWoW64取得を安全に拒否する動作を検証しており、ネイティブx86 Windowsでの取得試験ではありません。これはCIランナー上の試験であり、Sandboxie内の権限・Windows実機・SandMan統合の動作を示すものではありません。

## CLI

```text
SbxState pack <box-dir> <output.sbxstate|output.sbxbase> [--baseline] [--box-name NAME] [--app-name NAME] [--target-json FILE] [--memory-snapshot DIR]
SbxState verify <archive>
SbxState extract <archive> <new-destination-dir>
SbxState capture-memory <pid> <new-snapshot-dir> --acknowledge-sensitive-data
```

`pack`は入力フォルダーを`box/`配下へ格納し、`manifest.json`と`target.json`を付けます。`--target-json`にはEXE、引数、作業ディレクトリ、環境変数などのJSONを指定できます。`--baseline`を使う場合は`.sbxbase`として作成します。

`verify`はZstandardフレーム、コンテナ版数、全エントリのSHA-256、manifest JSON構造、`target.json`のJSON構文、実エントリ一覧を検証します。packとverifyはmanifestとtargetを含めて合計非圧縮サイズを制限します。`extract`は所有者専用の一時ディレクトリ（POSIX 0700／Windows保護ACL）に排他的・no-followで展開し、検証成功後にだけ新規出力先へ原子的に移します。既存の出力先を上書きすることはありません。実行ログはWindowsでは`%LOCALAPPDATA%\SbxState\logs\sbxstate-cli.log`、Linuxでは`~/.local/state/sbxstate/logs/sbxstate-cli.log`に追記します。

Windowsの`capture-memory`は、指定PIDのプロセスを一時停止し、コミット済み`MEM_PRIVATE`ページ（既定上限2 GiB、領域メタデータ1万件、100万の走査領域）を新しい保存先へ取得します。予約`MEM_PRIVATE`と`MEM_MAPPED`は状態・型・保護属性・保存方針を記録し、`MEM_IMAGE`ではさらにロード済みモジュールのパス、PEタイムスタンプ、SizeOfImageを記録します。イメージやマップ領域のバイト内容は保存しません。取得Agentと対象はx86/x64のビット数を揃え、同一ユーザー・同一Windowsセッションである必要があります。取得先には所有者保護ACLを設定し、`regions.json`と領域バイナリを原子的に公開します。PEB/TEB/KUSER_SHARED_DATAのページは除外し、読み取れないバイト範囲はオフセット付きで記録します。64-bit Windows上で32-bit AgentからWoW64対象を取ると64-bit側PEB/TEBを安全に除外できないため、その組み合わせは取得前に拒否します。`--acknowledge-sensitive-data`は機密メモリを保存することへの明示的な確認です。取得内容は秘密情報・認証情報を含み得ます。アーカイブはZstandard圧縮のみで暗号化しないため、合成データ以外を保存する場合は、保存先と配布先を含めて慎重に管理してください。

取得はプロセス全体のスナップショットではありません。コミット済み`MEM_PRIVATE`以外の領域内容は保存せず、書き込み可能イメージページや`MEM_MAPPED`内容、スパース化、スレッドのCPUコンテキスト、独立した完全な`modules.json`、ハンドル、レジストリ、配置照合、復元処理も未実装です。`MEM_IMAGE`の各領域には配置識別用のパス・タイムスタンプ・SizeOfImageを記録しますが、イメージのバイト列は含みません。`regions.json`の`restore_ready`は常に`false`です。`--memory-snapshot DIR`は取得済みフォルダーを`.sbxstate`の`memory/`へ格納する経路で、`.sbxbase`にはメモリデータを格納できません。メモリ取得フォルダーには有効な`regions.json`が必須です。メモリの保存・検証・展開は復元可能性を意味せず、実ボックスには適用しないでください。

## 安全上の注意

実ボックスから保存する前に、Sandboxieの既存操作でボックス内プロセスを終了し、サービスがレジストリハイブをアンロードしたことを確認してください。このCLIはその状態を確認できません。ライブの`RegHive`や使用中のファイルを直接パックしないでください。packはファイルシステムsnapshotではないため、処理中に他プロセスが入力フォルダーを書き換えない状態にしてください。

展開結果はアーカイブのレイアウト全体（`manifest.json`、`target.json`、`box/`）です。既存の`FileRootPath`へ上書きコピーしないでください。実際の復元は未実装です。CLIはパストラバーサル、Windows禁止名・ASCII/Unicode大小文字衝突、symlink/reparse point、不可能なファイル階層を拒否し、サイズ・件数に上限を設けていますが、アーカイブ対象ファイルのACL・NTFS代替データストリーム・ハードリンク・タイムスタンプは保持しません。

## 未実装・次のゲート

SandManの右クリックUI、プロセス追跡、box内Agent、実ボックス復元、ベースライン巻き戻し、Registry Only初期化、直前バックアップ、`.sbxbak`世代管理は未実装です。Windows向けASLR計測ツールとT1/T2/T3テスト対象は追加しましたが、実機の20回測定は未実施です。メモリ取得ではコミット済み`MEM_PRIVATE`の内容、領域の分類と保護属性、`MEM_IMAGE`のパス・PEタイムスタンプ・SizeOfImageのみを記録します。書き込み可能イメージ内容・マップ内容、スレッド／ハンドル状態、独立した完全なモジュール一覧、配置検証、メモリ・スレッド・ハンドル復元は未実装です。G1〜G4も未検証です。製品レベルの凍結・復元とは扱わないでください。

作業根拠は[実装調査](ANALYSIS.md)、判断・未検証事項は[DECISIONS.md](DECISIONS.md)、Windowsでの手動手順は[Step 1](USER_TEST_STEP1.md)と[ASLRスパイク](USER_TEST_STEP2_SPIKE.md)を参照してください。上流の公式リリースは[Sandboxie-PlusのGitHub Releases](https://github.com/sandboxie-plus/Sandboxie/releases)で確認できます。
