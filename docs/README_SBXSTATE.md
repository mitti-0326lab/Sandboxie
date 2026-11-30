# SbxState — Tier Aアーカイブ＋メモリ取得試作（開発プレビュー）

## いま使えるもの

`SbxState`は、Sandboxieに依存しないC++17のアーカイブ基盤です。停止済みのテスト用ボックス内容をZstandard圧縮された`.sbxstate`として保存し、SHA-256と形式を検証してから、**新規の空き先**へ展開できます。名前・メモ付き世代として`.sbxbase`を専用ストアへ保存し、検証後にTier Aで巻き戻すCLI試作もあります。Windowsには、同一ユーザー・同一セッションの指定プロセスからコミット済み`MEM_PRIVATE`、書き込み可能な`MEM_IMAGE`、コミット済み`MEM_MAPPED`の内容、ネイティブ形式のスレッド`CONTEXT`、ロード済みモジュール一覧を保存する試作を追加しました。完全にゼロのページは対応ファイルシステムでスパース化します。予約`MEM_PRIVATE`と読み取り専用`MEM_IMAGE`は分類・配置情報のみです。`MEM_MAPPED`はバイト列を取得しますが共有関係を維持せず、保存データは復元できません。

凍結・復元は現在もCLI試作のみです。既存SandManの`SbieView`には、`FileRoot\drive`配下から`.exe`を選択して`RunStart`で起動する簡易ランチャーを追加しましたが、Windowsで未ビルド・未実行であり、保存・復元・停止確認機能ではありません。Tier Aのディレクトリ差し替え、baseline世代保存・巻き戻し、Registry Onlyのファイル退避・復旧はいずれもプロトタイプで、Sandboxieのプロセス停止・`RegHive`アンロード確認、設定からの`FileRootPath`取得、SandManとの凍結・復元連携はありません。停止・アンロードの確認フラグは呼び出し側の申告にすぎません。`restore-tier-a`、`save-baseline`、`reset-to-baseline`、`reset-registry-only`、`restore-registry-backup`は、使い捨てテストフォルダーだけに使用してください。baseline世代上限に達した場合は新規保存を拒否し、既存世代を自動削除しません。巻き戻し時も直前の全体状態を兄弟`.sbxbak-*`へ保持し、上限到達時は操作を拒否します。Registry Onlyは`RegHive`と`RegHive.LOG*`だけを兄弟の非公開バックアップへ原子的に移動し、他のボックスファイルを変更しません。メモリ取得はプロセスを一時停止してページを読み取るため、機密情報を含む可能性があり、取得後の復元もできません。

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

Linux ReleaseビルドとCTest（1/1）は通過済みで、Tier Aの暗黙親ディレクトリ、アーカイブ差し替え、公開／ロールバック／cleanup失敗注入、Registry Onlyの対象限定・rollback・symlink拒否を含みます。メモリ取得試作のx64回帰試験は[run 46447049512](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46447049512)で成功し、private／書き込み可能image／mappedのマーカー、ゼロページ、スレッド`CONTEXT`、`modules.json`、`handles.json`、ハンドル上限拒否、アーカイブ往復を検証しました。Tier Aを含むWindows x86/x64 [run 46457657450](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46457657450)はDACL継承検証まで成功し、[run 46461428431](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46461428431)ではRegistry Onlyの退避・世代上限・復旧往復が成功しました。最新baseline対応[run 46467054464](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46467054464)もx86/x64双方のBuild・CTest・Probe・CLI smoke testが成功し、名前・メモ表示、世代上限、巻き戻し、直前backup保持と、Windows case-alias／archive差し替え拒否テストを通過しました。x86 CIはx64 Windows上のWoW64取得を安全に拒否する経路の試験であり、ネイティブx86 Windowsでの取得ではありません。いずれのCIもSandboxie実機・SandMan統合を示すものではありません。

## CLI

```text
  SbxState pack <box-dir> <output.sbxstate|output.sbxbase> [--baseline] [--box-name NAME] [--app-name NAME] [--target-json FILE] [--memory-snapshot DIR]
  SbxState verify <archive>
  SbxState extract <archive> <new-destination-dir>
  SbxState restore-tier-a <archive> <existing-test-box-dir> --apply --confirm-processes-stopped --confirm-registry-unloaded
  SbxState save-baseline <box-dir> <baseline-store-dir> --name NAME --memo TEXT --apply --confirm-processes-stopped --confirm-registry-unloaded [--max-generations N]
  SbxState reset-to-baseline <box-dir> <baseline.sbxbase> --apply --confirm-processes-stopped --confirm-registry-unloaded [--max-backups N] [--max-wait-ms N]
  SbxState reset-registry-only <test-box-dir> --apply --confirm-processes-stopped --confirm-registry-unloaded [--max-backups N] [--max-wait-ms N]
  SbxState restore-registry-backup <test-box-dir> <backup-dir> --apply --confirm-processes-stopped --confirm-registry-unloaded [--max-wait-ms N]
  SbxState capture-memory <pid> <new-snapshot-dir> --acknowledge-sensitive-data
```

`pack`は入力フォルダーを`box/`配下へ格納し、`manifest.json`と`target.json`を付けます。`--target-json`にはEXE、引数、作業ディレクトリ、環境変数などのJSONを指定できます。`--baseline`を使う場合は`.sbxbase`として作成します。`save-baseline`は名前・メモをmanifestへ格納した`.sbxbase`世代を保存し、`--max-generations`（既定20）の上限を超える場合は新規保存を拒否します。並行保存時の上限競合を防ぐため、ストアには管理用`.sbxstate-baseline-generations.lock`を保持します（世代数には含めません。削除しないでください）。`verify`はbaseline名とメモも表示します。`reset-to-baseline`はbaselineの`box/`だけを検証後に適用し、既存フォルダーを兄弟`.sbxbak-*`へ退避します。メモリ・target情報は適用せず、プロセス起動もしません。

`verify`はZstandardフレーム、コンテナ版数、全エントリのSHA-256、manifest JSON構造、`target.json`のJSON構文、実エントリ一覧を検証します。packとverifyはmanifestとtargetを含めて合計非圧縮サイズを制限します。`extract`は所有者専用の一時ディレクトリ（POSIX 0700／Windows保護ACL）に排他的・no-followで展開し、検証成功後にだけ新規出力先へ原子的に移します。既存の出力先を上書きすることはありません。実行ログはWindowsでは`%LOCALAPPDATA%\SbxState\logs\sbxstate-cli.log`、Linuxでは`~/.local/state/sbxstate/logs/sbxstate-cli.log`に追記します。

Windowsの`capture-memory`は、指定PIDのプロセスを一時停止し、コミット済み`MEM_PRIVATE`、書き込み可能なコミット済み`MEM_IMAGE`、コミット済み`MEM_MAPPED`（合計既定上限2 GiB、領域メタデータ1万件、100万の走査領域、スレッド・モジュール各4096件）を取得します。予約`MEM_PRIVATE`と読み取り専用`MEM_IMAGE`は分類・属性のみを記録し、各`MEM_IMAGE`にはモジュールパス・PEタイムスタンプ・SizeOfImageを記録します。完全に読み取れたゼロページは`zero_ranges`に記録し、ファイルシステムが対応すれば領域バイナリをスパースファイルとして保存します。停止中の全スレッドについて、Agentと同じビット数のWindows `CONTEXT_ALL`構造体を個別バイナリに保存し、`threads.json`にTEB・スタック範囲・フラグを記録します。ロード済みイメージのベース・名前・パス・タイムスタンプ・SizeOfImageは`modules.json`にも独立して記録します。AVX等の拡張XSTATEとWoW64の64-bit側コンテキストは未取得です。`MEM_MAPPED`は内容を保存しますが、ファイル-backed／名前付きセクションを再オープンせず、共有関係を維持しないバイト列として記録し、その警告をメタデータ・CLI・ログに出します。取得Agentと対象はx86/x64のビット数を揃え、同一ユーザー・同一Windowsセッションである必要があります。取得先には所有者保護ACLを設定し、`regions.json`・スレッド・モジュール・領域ファイルを含むフォルダー全体を原子的に公開します。PEB/TEB/KUSER_SHARED_DATAのページは除外し、未読範囲とシステム除外範囲を別々に記録します。64-bit Windows上で32-bit AgentからWoW64対象を取ると64-bit側PEB/TEBを安全に除外できないため、その組み合わせは取得前に拒否します。`--acknowledge-sensitive-data`は機密メモリを保存することへの明示的な確認です。取得内容は秘密情報・認証情報を含み得ます。アーカイブはZstandard圧縮のみで暗号化しないため、合成データ以外を保存する場合は、保存先と配布先を含めて慎重に管理してください。

取得はプロセス全体の復元可能なスナップショットではありません。読み取り専用`MEM_IMAGE`のバイト内容は取得せず、マップされたファイル／名前付きセクションの再オープン性は調査せず共有性も維持しません。スレッド保存は通常の`CONTEXT_ALL`構造体に限り、AVX等のXSTATEとWoW64のネイティブ側コンテキストは含みません。`handles.json`にはシステム拡張ハンドル表から取得したハンドル値・型・名前・Fileハンドルの位置をベストエフォートで記録しますが、照会失敗やタイムアウトは`metadata_complete:false`等で明示し、記録値を使ったハンドルの再複製・再接続・復元機能はありません。ブートID・環境ブロック・配置照合・メモリ／スレッド／ハンドル復元は未実装です。`regions.json`の`restore_ready`は常に`false`です。`--memory-snapshot DIR`は取得済みフォルダーを`.sbxstate`の`memory/`へ格納する経路で、`.sbxbase`にはメモリデータを格納できません。メモリ取得フォルダーには有効な`regions.json`が必須です。メモリの保存・検証・展開は復元可能性を意味せず、実ボックスには適用しないでください。

## 安全上の注意

実ボックスから保存する前に、Sandboxieの既存操作でボックス内プロセスを終了し、サービスがレジストリハイブをアンロードしたことを確認してください。このCLIはその状態を確認できません。ライブの`RegHive`や使用中のファイルを直接パックしないでください。packはファイルシステムsnapshotではないため、処理中に他プロセスが入力フォルダーを書き換えない状態にしてください。

`extract`はアーカイブ全体（`manifest.json`、`target.json`、`box/`）を新しい場所へ展開します。Tier Aの`restore-tier-a`は検証済みの`box/`を所有者専用の一時ステージへ展開し、旧ディレクトリを同じ親の`.sbxbak-*`に退避してからステージを原子的に公開します。公開後、Windowsでは`SetNamedSecurityInfoW`で旧ルートのDACLと保護状態を適用し、継承可能なACEを復元済みの子へ伝播します。Linuxでは旧ルートのPOSIX rwx権限を適用します。適用失敗時はロールバックを試みます。`memory/`は適用せず、対象プロセスも起動しません。ファイル単位のACL、NTFS代替データストリーム、ハードリンク、タイムスタンプ、属性、POSIXの所有者・グループ・ACLは保存しません。これはSandboxie統合前のプロトタイプで、実際の`FileRootPath`へは使わないでください。CLIはパストラバーサル、Windows禁止名・ASCII/Unicode大小文字衝突、symlink/reparse point、不可能なファイル階層を拒否し、サイズ・件数に上限を設けています。ただしWindowsの検査・操作はパス名ベースで、トランザクション中に親ディレクトリをハンドルで固定しません。非協調プロセスによる同時rename/reparse差し替えへの完全な耐性はありません。試験対象と全親フォルダーを信頼できるユーザーだけが変更できる状態にし、同時書き込みを避けてください。

`reset-registry-only`は、確認フラグに加えて既存バックアップ世代数（既定上限20）とファイルサイズ・空き容量を検査し、`RegHive`と大小文字を無視した`RegHive.LOG*`だけを`<box>.sbxbak-registry*`へ移動します。ファイルは削除せず、上限到達時も既存世代を自動削除しません。失敗時は移動済みのファイルを戻し、戻せない場合はバックアップ位置をエラーに残します。`restore-registry-backup`は同じ兄弟ディレクトリにあるバックアップだけを受け付け、復旧先に同名レジストリファイルがある場合は上書きせず拒否します。これはファイルシステム上の試作であり、実際のハイブのアンロード状態やSandboxieサービスのロック解除を確認できません。

## 未実装・次のゲート

SandManの右クリックUI、プロセス追跡、box内Agent、Sandboxie連携した実ボックス操作、baseline管理UI、設定からの`FileRootPath`解決は未実装です。baseline世代保存・巻き戻しと直前の全体バックアップは独立CLIの試作で、Windows x86/x64 CI [run 46467054464](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46467054464)を通過しましたが、Sandboxie実機には使用できません。Registry Onlyのファイル退避・復旧もCLI試作のみです。現在のTier Aは停止・Hiveアンロードの実測をせずにダミー入力を差し替えるプロトタイプで、Windows実機確認は未完了です。Tier Aの失敗注入はLinuxでのみ確認しています。Windows向けASLR計測ツールとT1/T2/T3テスト対象は追加しましたが、x86/x64実機の各20回測定は未実施です。メモリ取得はスナップショット試作に限られ、ハンドル復元、XSTATE/WoW64ネイティブ側コンテキスト、配置照合とメモリ／スレッド復元は未実装です。mapped共有性も維持されません。G1〜G4は未検証で、仕様書の全要素が揃うまでは作業を完了扱いにしません。

作業根拠は[実装調査](ANALYSIS.md)、判断・未検証事項は[DECISIONS.md](DECISIONS.md)、Windowsでの手動手順は[Step 1](USER_TEST_STEP1.md)、[ASLRスパイク](USER_TEST_STEP2_SPIKE.md)、[Step 4 Registry Only・baseline試験](USER_TEST_STEP4.md)を参照してください。上流の公式リリースは[Sandboxie-PlusのGitHub Releases](https://github.com/sandboxie-plus/Sandboxie/releases)で確認できます。
