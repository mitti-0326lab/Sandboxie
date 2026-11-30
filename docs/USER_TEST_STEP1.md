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

Visual Studio構成では`build\sbxstate-x64\Release\SbxState.exe`と`build\sbxstate-x64\Release\SbxStateProbe.exe`、Ninja構成では両方ともビルドディレクトリ直下に生成されます。プローブは後述の手順で専用の使い捨てボックス内から実行します。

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

## 3. Sandboxie内のアクセス権プローブ

この試験はSandboxie-Plusをインストール済みのWindowsでのみ実施します。専用の使い捨てボックスを作成し、GitHub Actionsのx64またはx86成果物から`SbxStateProbe.exe`を取り出してください。インストール先が標準以外の場合は`$start`を調整します。

```powershell
$start = Join-Path $env:ProgramFiles 'Sandboxie-Plus\Start.exe'
$box = 'SbxStateProbe'
$probe = (Resolve-Path '.\SbxStateProbe.exe').Path
& $start "/box:$box" $probe
```

Probeは同じボックス内で自分の子プロセスを起動し、`OpenProcess`（指定された権限の組み合わせと個別権限）、`ReadProcessMemory`、`VirtualQueryEx`による子の専用4 KiB領域検証、`WriteProcessMemory`（書き込み前に1 byteを読み取って保存し、同じ値へ復元）、`NtQueryVirtualMemory`、`NtQuerySystemInformation(SystemExtendedHandleInformation)`、`DuplicateHandle`、`NtSuspendProcess`/`NtResumeProcess`の成否を記録します。Win32 API失敗、データ検証失敗、NT関数export解決失敗、安全上の依存関係による未試行、実際に返ったNTSTATUSは別フィールドです。OpenProcess/APIの`attempted`も記録し、Resumeの初回失敗と安全回復の再試行も区別します。子プロセスの終了確認が取れない場合は一時フォルダーを残し、終了API自体の失敗も別に記録します。作業フォルダーの削除試行・成否・エラーもJSONに記録し、削除できない場合は標準エラーにも出力します。JSONは`format_version: 2`です。`CreateRemoteThread`は実行しません。権限拒否は診断結果であり、Sandboxieの保護を緩めて通すテストではありません。

結果はボックス内の仮想化された`%TEMP%\sbxprobe_result.json`にアトミックに出力されます。SandManのそのボックスの「Browse Files」から`sbxprobe_result.json`を探して回収してください。x86版はx64 Windows上ではWoW64プローブとして動作しますが、この診断はメモリ復元のWoW64対応を意味しません。APIの成否は環境依存なので、拒否された項目もそのまま報告してください。

## 4. Sandboxie環境での注意

このCLIはSandboxieサービスとの連携をまだ持ちません。実ボックスの`FileRootPath`を入力にする場合も、実験用のコピーを作り、ボックス内のプロセスがゼロでRegHiveがアンロード済みであることを人手で確認してからにしてください。出力アーカイブを本番ボックスへ展開しないでください。

## 5. 報告テンプレート

```text
Windows version/build:
Visual Studio version:
Build architecture (x64/x86):
Build / ctest result:
Pack / verify / extract result:
Existing-destination refusal:
Observed error / log path:
SbxStateProbe architecture / child_ready / early-exit code / termination error / cleanup status:
OpenProcess combined / individual rights:
Read / allocation validation / write-byte backup / write / restore memory results:
NtQueryVirtualMemory / NtQuerySystemInformation results:
DuplicateHandle / suspend / resume initial + retry results:
Probe JSON path inside the box:
Notes:
```

CLIログは`%LOCALAPPDATA%\SbxState\logs\sbxstate-cli.log`に出ます。
