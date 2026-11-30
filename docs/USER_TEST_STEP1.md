# USER TEST — Tier Aアーカイブ基盤（Windows）

この手順は、Windowsで`SbxState.exe`のビルド・保存・検証・新規展開を確認するものです。Sandboxieへの自動操作や実ボックスの復元は行いません。必ず使い捨てのテストフォルダーを使ってください。

## 1. ビルド

Visual Studio 2022のC++デスクトップ開発ツール、CMake、Ninjaを用意し、SandboxieソースのルートでPowerShellを開きます。ネットワーク接続が必要です（Zstandard v1.5.7を取得します）。

```powershell
cmake -S sbxstate -B build/sbxstate-x64 -G "Visual Studio 17 2022" -A x64
cmake --build build/sbxstate-x64 --config Release
ctest --test-dir build/sbxstate-x64 -C Release --output-on-failure
```

32bit版も確認する場合：

```powershell
cmake -S sbxstate -B build/sbxstate-x86 -G "Visual Studio 17 2022" -A Win32
cmake --build build/sbxstate-x86 --config Release
ctest --test-dir build/sbxstate-x86 -C Release --output-on-failure
```

実行ファイルは`build\sbxstate-x64\Release\SbxState.exe`（Ninja構成の場合はビルドディレクトリ直下）です。

## 2. 使い捨てフォルダーの往復テスト

```powershell
$cli = ".\build\sbxstate-x64\Release\SbxState.exe"
New-Item -ItemType Directory -Force .\tmp\box-copy\drive\C\TestApp | Out-Null
Set-Content .\tmp\box-copy\drive\C\TestApp\state.txt "test state"
New-Item -ItemType Directory -Force .\tmp\box-copy\empty-dir | Out-Null
& $cli pack .\tmp\box-copy .\tmp\test.sbxstate --box-name TestBox --app-name TestApp
& $cli verify .\tmp\test.sbxstate
& $cli extract .\tmp\test.sbxstate .\tmp\restored-layout
Get-Content .\tmp\restored-layout\box\drive\C\TestApp\state.txt
Test-Path .\tmp\restored-layout\box\empty-dir
```

期待結果は、作成・検証・展開が終了コード0、内容が`test state`、空フォルダーの存在が`True`であることです。`restored-layout`はアーカイブの中間レイアウトであり、Sandboxieの実ボックスへコピーしてはいけません。

既存先保護を確認するには、出力先にファイルを作ってから同じ`extract`を実行します。コマンドは`DestinationExists`で失敗し、既存ファイルの内容は変わらないことが期待結果です。パストラバーサル拒否・破損データ拒否はCTestで自動確認します。

## 3. Sandboxie環境での注意

このCLIはSandboxieサービスとの連携をまだ持ちません。実ボックスの`FileRootPath`を入力にする場合も、実験用のコピーを作り、ボックス内のプロセスがゼロでRegHiveがアンロード済みであることを人手で確認してからにしてください。出力アーカイブを本番ボックスへ展開しないでください。

## 4. 報告テンプレート

```text
Windows version/build:
Visual Studio version:
Build architecture (x64/x86):
Build / ctest result:
Pack / verify / extract result:
Existing-destination refusal:
Observed error / log path:
Notes:
```

CLIログは`%LOCALAPPDATA%\SbxState\logs\sbxstate-cli.log`に出ます。