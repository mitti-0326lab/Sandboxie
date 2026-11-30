# USER TEST — Step 4: Registry Only／Baseline CLIプロトタイプ

> **重要：この手順は使い捨てのダミーフォルダーだけで実施してください。** CLIはSandboxieサービスのプロセス数、RegHiveのロード状態、`FileRootPath`を確認できません。Sandboxie実ボックスや実データには使用しないでください。

## この試験で確認すること

Registry Onlyでは、`RegHive`と`RegHive.LOG*`だけが同じ親のバックアップへ移り、他ファイルは変化しないこと、世代上限、上書き拒否、バックアップからの復旧を確認します。

Baselineでは、名前・メモ付き`.sbxbase`世代の保存と検証、世代上限時の拒否、検証済み`box/`の巻き戻し、巻き戻し前の全体状態が兄弟`.sbxbak-*`へ保持されることを確認します。どちらもSandboxieとの連携、実ハイブの論理的一貫性、実ボックスへの安全な適用を証明する試験ではありません。

試験フォルダーとその全親は、信頼できるユーザーだけが書き込める場所に置いてください。パス検査はpath-basedであり、試験中の同時rename/reparse差し替えを防ぐhandle-relative操作にはなっていません。並行してフォルダーを変更するプロセスがある場合は試験を中止してください。

## 事前準備

Windows x64またはx86向けの`SbxState.exe`を用意します。x86版はx86 Windows、x64版はx64 Windowsを対象にします。CTestが通ることを確認してください。以下はx64用buildディレクトリ名の例です。x86の場合は`build/sbxstate-x86`へ読み替えてください。

```powershell
ctest --test-dir build/sbxstate-x64 -C Release --output-on-failure
```

## Registry Only：ダミーフォルダーで退避・復旧

1. 一意な使い捨て親フォルダーを作り、ダミーのhive、ログ、関係のないファイルを用意します。実際のSandboxieパスは指定しません。

   ```powershell
   $exe = (Resolve-Path .\SbxState.exe).Path
   $parent = Join-Path $env:TEMP ("sbxstate-step4-" + [guid]::NewGuid().ToString("N"))
   $box = Join-Path $parent "TestBox"
   New-Item -ItemType Directory -Path $box -Force | Out-Null
   [IO.File]::WriteAllText((Join-Path $box "RegHive"), "dummy-hive")
   [IO.File]::WriteAllText((Join-Path $box "RegHive.LOG1"), "dummy-log-one")
   [IO.File]::WriteAllText((Join-Path $box "reghive.log2"), "dummy-log-two")
   [IO.File]::WriteAllText((Join-Path $box "FilePaths.dat"), "must-remain")
   ```

2. **このダミーだけ**を対象に退避します。確認フラグは利用者側の申告であり、Sandboxieの状態検出ではありません。`--max-backups 1`は上限試験用です。

   ```powershell
   & $exe reset-registry-only $box --apply --confirm-processes-stopped --confirm-registry-unloaded --max-backups 1
   if ($LASTEXITCODE -ne 0) { throw "Registry reset failed: $LASTEXITCODE" }
   $backup = Get-ChildItem -LiteralPath $parent -Directory -Filter "TestBox.sbxbak-registry*" | Select-Object -First 1
   if ($null -eq $backup) { throw "Registry backup directory was not created" }
   ```

3. `TestBox`から`RegHive`と両LOGファイルがなくなり、`FilePaths.dat`が`must-remain`のままであることを確認します。バックアップに元データがあり、CLIログに操作結果が記録されることも確認します。

   ```powershell
   Get-ChildItem -LiteralPath $box
   Get-ChildItem -LiteralPath $backup.FullName
   Get-Content -Raw (Join-Path $box "FilePaths.dat")
   Get-Content -LiteralPath (Join-Path $env:LOCALAPPDATA "SbxState\logs\sbxstate-cli.log") -Tail 20
   ```

4. 世代上限を確認します。新しいダミー`RegHive`を作り、上限1のまま再実行します。コマンドが失敗し、新しい`RegHive`が変更されないことを確認してから、復旧先との名前衝突を避けるため削除します。

   ```powershell
   [IO.File]::WriteAllText((Join-Path $box "RegHive"), "new-dummy-hive")
   & $exe reset-registry-only $box --apply --confirm-processes-stopped --confirm-registry-unloaded --max-backups 1
   if ($LASTEXITCODE -eq 0) { throw "Generation limit was not enforced" }
   if ((Get-Content -Raw (Join-Path $box "RegHive")) -ne "new-dummy-hive") { throw "Current hive changed after refusal" }
   Remove-Item -LiteralPath (Join-Path $box "RegHive")
   ```

5. 最初のバックアップから復旧します。復旧先に同名ファイルがある場合は上書きせず拒否します。

   ```powershell
   & $exe restore-registry-backup $box $backup.FullName --apply --confirm-processes-stopped --confirm-registry-unloaded
   if ($LASTEXITCODE -ne 0) { throw "Registry backup restore failed: $LASTEXITCODE" }
   if ((Get-Content -Raw (Join-Path $box "RegHive")) -ne "dummy-hive") { throw "Hive bytes do not match" }
   if ((Get-Content -Raw (Join-Path $box "RegHive.LOG1")) -ne "dummy-log-one") { throw "LOG1 bytes do not match" }
   if ((Get-Content -Raw (Join-Path $box "reghive.log2")) -ne "dummy-log-two") { throw "LOG2 bytes do not match" }
   if ((Get-Content -Raw (Join-Path $box "FilePaths.dat")) -ne "must-remain") { throw "Unrelated box file changed" }
   ```

   成功後、空になったバックアップディレクトリは通常削除されます。cleanup警告が出た場合は、データ復旧と空ディレクトリの残存を分けて記録してください。

## Baseline：名前付き世代保存・巻き戻し

以下は独立した別のダミーボックスを使用します。`save-baseline`と`reset-to-baseline`も実ボックスに対して実行してはいけません。

1. baselineストアとダミーボックスを作り、初期状態を書き込みます。

   ```powershell
   $baselineBox = Join-Path $parent "BaselineBox"
   $baselineStore = Join-Path $parent "Baselines"
   New-Item -ItemType Directory -Path $baselineBox, $baselineStore -Force | Out-Null
   [IO.File]::WriteAllText((Join-Path $baselineBox "state.txt"), "baseline-state")
   [IO.File]::WriteAllText((Join-Path $baselineBox "restore-me.txt"), "baseline-file")
   ```

2. 名前とメモを付けて世代を保存し、アーカイブを検証します。`verify`の出力にbaseline名・メモが表示され、ストアに`.sbxbase`が1つあることを確認します。

   ```powershell
   & $exe save-baseline $baselineBox $baselineStore --name "Step4 initial" --memo "Disposable baseline smoke test" --apply --confirm-processes-stopped --confirm-registry-unloaded --max-generations 1
   if ($LASTEXITCODE -ne 0) { throw "Baseline save failed: $LASTEXITCODE" }
   $baseline = Get-ChildItem -LiteralPath $baselineStore -File -Filter "*.sbxbase" | Select-Object -First 1
   if ($null -eq $baseline) { throw "Baseline archive was not created" }
   & $exe verify $baseline.FullName
   if ($LASTEXITCODE -ne 0) { throw "Baseline verification failed: $LASTEXITCODE" }
   ```

3. 上限1のまま同じストアへもう一度保存を試みます。失敗し、`.sbxbase`世代が1つのままであることを確認してください。既存世代は自動削除されません。

   ```powershell
   & $exe save-baseline $baselineBox $baselineStore --name "Should be refused" --memo "Generation limit test" --apply --confirm-processes-stopped --confirm-registry-unloaded --max-generations 1
   if ($LASTEXITCODE -eq 0) { throw "Baseline generation limit was not enforced" }
   if (@(Get-ChildItem -LiteralPath $baselineStore -File -Filter "*.sbxbase").Count -ne 1) { throw "Unexpected baseline generation count" }
   ```

4. ダミーボックスを意図的に変更し、baselineへ巻き戻します。巻き戻し後は初期ファイルが復元され、後から追加したファイルが消え、変更前の状態が`BaselineBox.sbxbak-*`に残ることを確認します。

   ```powershell
   [IO.File]::WriteAllText((Join-Path $baselineBox "state.txt"), "changed-state")
   Remove-Item -LiteralPath (Join-Path $baselineBox "restore-me.txt")
   [IO.File]::WriteAllText((Join-Path $baselineBox "new-file.txt"), "must-disappear")
   & $exe reset-to-baseline $baselineBox $baseline.FullName --apply --confirm-processes-stopped --confirm-registry-unloaded --max-backups 2
   if ($LASTEXITCODE -ne 0) { throw "Baseline reset failed: $LASTEXITCODE" }
   if ((Get-Content -Raw (Join-Path $baselineBox "state.txt")) -ne "baseline-state") { throw "Baseline state was not restored" }
   if ((Get-Content -Raw (Join-Path $baselineBox "restore-me.txt")) -ne "baseline-file") { throw "Baseline file was not restored" }
   if (Test-Path -LiteralPath (Join-Path $baselineBox "new-file.txt")) { throw "Post-baseline file still exists" }
   $wholeBackup = Get-ChildItem -LiteralPath $parent -Directory -Filter "BaselineBox.sbxbak-*" | Select-Object -First 1
   if ($null -eq $wholeBackup) { throw "Previous whole-box backup was not retained" }
   if ((Get-Content -Raw (Join-Path $wholeBackup.FullName "state.txt")) -ne "changed-state") { throw "Previous box backup is incorrect" }
   ```

## 安全境界と未実装

- 停止・Hiveアンロード確認フラグは呼び出し元の申告です。Sandboxieサービスへの照会や、実際のハイブ解放を待つ処理はありません。
- Registry Onlyは選んだファイルだけを兄弟バックアップへ移動し、baseline巻き戻しは`box/`だけを適用します。いずれも既存世代を自動削除せず、失敗時は可能な範囲でロールバックします。
- 設定からの`FileRootPath`取得、SandMan UI、実ボックスの操作、危険操作確認UI、プロセス停止・Hive unloadの実測は未実装です。実ボックスに対するFreeze/Restore/Resetとして扱わないでください。
- CTestはダミーディレクトリで往復・上限・上書き拒否・Linux symlink拒否を検証します。Windows CI [run 46461428431](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46461428431)はRegistry Onlyの退避・世代上限・復旧を、最新[run 46467054464](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46467054464)はbaseline名・メモ・世代上限・巻き戻し・直前backup保持をx86/x64のダミーフォルダーで検証しました。Windows実機のSandboxieボックス、Hive unload、ACL・ロック状態、SandManとの統合試験は未実施です。
- どの試験でも終了後に結果を確認してから、使い捨て親フォルダーだけを削除します。

## 報告テンプレート

```text
Windows version/build:
CLI architecture:
CTest result:
Registry dummy files backed up / unrelated file unchanged:
Registry generation limit / backup restore:
Baseline name and memo shown by verify:
Baseline generation limit:
Baseline rollback content:
Previous whole-box .sbxbak retained:
Log path and warnings/errors:
Any leftover staging or backup directory:
```
