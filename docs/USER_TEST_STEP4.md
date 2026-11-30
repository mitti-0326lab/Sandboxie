# USER TEST — Step 4: Registry Only退避・復旧プロトタイプ

> **重要：この手順は使い捨てのダミーフォルダーだけで実施してください。** 現在のCLIはSandboxieサービスのプロセス数、RegHiveのロード状態、`FileRootPath`を確認できず、Sandboxie実ボックスに対する操作ではありません。実ボックスへは使用しないでください。

## この試験で確認すること

`reset-registry-only`が`RegHive`と`RegHive.LOG*`だけを同じ親の所有者専用バックアップへ移し、その他のファイルを変更しないことを確認します。続けて、既存hiveを上書きせずに拒否すること、世代上限で停止すること、選択したバックアップから元のファイルを戻せることを試します。レジストリハイブの論理的一貫性やSandboxieとの連携を証明する試験ではありません。

## 事前準備

Windows x64またはx86向けの`SbxState.exe`を用意します。x86版はx86 Windowsを、x64版はx64 Windowsを対象にしてください。作業前にリポジトリのCTestが通ることを確認します。

```powershell
ctest --test-dir build/sbxstate-x64 -C Release --output-on-failure
```

## ダミーフォルダーでの試験

1. PowerShellで一意な使い捨て親フォルダーを作り、ダミーのhive、ログ、関係のないファイルを用意します。ここでは実際のSandboxieパスを指定しません。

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

2. **このダミーだけ**を対象に退避を実行します。確認フラグは利用者側の申告であり、プログラムがSandboxieの状態を検出したものではありません。`--max-backups 1`は上限試験を簡単にします。

   ```powershell
   & $exe reset-registry-only $box --apply --confirm-processes-stopped --confirm-registry-unloaded --max-backups 1
   if ($LASTEXITCODE -ne 0) { throw "Registry reset failed: $LASTEXITCODE" }
   $backup = Get-ChildItem -LiteralPath $parent -Directory -Filter "TestBox.sbxbak-registry*" | Select-Object -First 1
   if ($null -eq $backup) { throw "Registry backup directory was not created" }
   ```

3. `TestBox`から`RegHive`と両方のLOGファイルがなくなり、`FilePaths.dat`は`must-remain`のままであることを確認します。バックアップにはダミーの元データが残り、ログに操作結果とパスが記録されるはずです。

   ```powershell
   Get-ChildItem -LiteralPath $box
   Get-ChildItem -LiteralPath $backup.FullName
   Get-Content -Raw (Join-Path $box "FilePaths.dat")
   Get-Content -LiteralPath (Join-Path $env:LOCALAPPDATA "SbxState\logs\sbxstate-cli.log") -Tail 20
   ```

4. 世代上限の拒否を確認します。新しいダミー`RegHive`を作り、上限1のまま再実行します。コマンドが失敗し、新しい`RegHive`がそのまま残ることを確認してください。

   ```powershell
   [IO.File]::WriteAllText((Join-Path $box "RegHive"), "new-dummy-hive")
   & $exe reset-registry-only $box --apply --confirm-processes-stopped --confirm-registry-unloaded --max-backups 1
   if ($LASTEXITCODE -eq 0) { throw "Generation limit was not enforced" }
   if ((Get-Content -Raw (Join-Path $box "RegHive")) -ne "new-dummy-hive") { throw "Current hive changed after refusal" }
   Remove-Item -LiteralPath (Join-Path $box "RegHive")
   ```

5. 最初のバックアップから復旧します。復旧先に同名ファイルがあると上書きせず拒否するため、上のテスト用ファイルを取り除いてから実行します。

   ```powershell
   & $exe restore-registry-backup $box $backup.FullName --apply --confirm-processes-stopped --confirm-registry-unloaded
   if ($LASTEXITCODE -ne 0) { throw "Registry backup restore failed: $LASTEXITCODE" }
   if ((Get-Content -Raw (Join-Path $box "RegHive")) -ne "dummy-hive") { throw "Hive bytes do not match" }
   if ((Get-Content -Raw (Join-Path $box "RegHive.LOG1")) -ne "dummy-log-one") { throw "LOG1 bytes do not match" }
   if ((Get-Content -Raw (Join-Path $box "reghive.log2")) -ne "dummy-log-two") { throw "LOG2 bytes do not match" }
   if ((Get-Content -Raw (Join-Path $box "FilePaths.dat")) -ne "must-remain") { throw "Unrelated box file changed" }
   ```

   復旧成功後、通常は空になったバックアップディレクトリも削除されます。CLIがcleanup警告を出した場合は、レジストリデータ自体の復旧成否と、残った空ディレクトリを分けて報告してください。

## 安全上の境界と既知の未実装

- プロセス停止・Hiveアンロードのフラグは呼び出し元の申告です。Sandboxieサービスへの照会や、実際のハイブ解放を待つ処理はありません。
- 現行試作はデータ移動を原子的renameで行い、部分失敗時には戻せる範囲でロールバックします。バックアップ世代を自動削除しません。
- バックアップ先は`FileRootPath`の兄弟ディレクトリです。全体の`.sbxbak`管理、SandManの復旧メニュー、設定からのパス解決、実ボックスの操作、ベースライン保存・巻き戻しはまだ未実装です。
- CTestはダミーのディレクトリで往復、上限、上書き拒否、Linux symlink拒否を検証します。Windows上のSandboxie実ボックス、Hive unload、ACL・ロック状態の結合試験は未実施です。

## 報告テンプレート

```text
Windows version/build:
CLI architecture:
CTest result:
Dummy hive/log files backed up:
Unrelated FilePaths.dat unchanged:
Generation limit refused without changing current hive:
Backup recovery result:
Log path and warnings/errors:
Any leftover backup directory:
```
