# 実機テスト：ASLR配置スパイク（Step 2）

## 目的と安全上の注意

このテストは、同じテスト用EXEをWindows上で起動したときに、イメージ、全ロード済みモジュール、PEB/TEB、メインスレッドのスタック、既定ヒープのアドレスがどの程度一致するかを測るものです。結果はメモリ復元が可能だという保証ではありません。

テストは使い捨て可能なWindows VMまたは検証用PCで行ってください。通常のx86/x64測定では管理者権限やレジストリ変更は不要です。普段使いのPCで`MoveImages=0`を試さないでください。元のEXEやSandboxieの設定は変更しません。

`SbxStateAslrSpike.exe`は、引数に渡したテストEXEだけを`CREATE_SUSPENDED`で起動し、その後レイアウト情報を取得するために再開します。正常・`DYNAMICBASE`無効ビルド・リトライの測定結果をJSON v2に出します。主要アドレスに加えて、その瞬間にロード済みの全モジュール名とベースアドレスを記録し、完全一致率の判定にも含めます。テスト対象はレポートを書いた後すぐ終了します。

## 1. CI成果物を準備

GitHub Actionsの`sbxstate-core`ワークフローから、同じコミットの`sbxstate-core-x64-...`と`sbxstate-core-x86-...`成果物をダウンロードし、別々のフォルダーに展開します。各フォルダーに次のファイルがあることを確認してください。

- `SbxStateAslrSpike.exe`
- `SbxStateTestT1.exe`（通常ビルド）
- `SbxStateTestT1NoAslr.exe`（`/DYNAMICBASE:NO`でリンクした計測用コピー）
- `SbxStateTestT2.exe`、`SbxStateTestT3.exe`

x64フォルダー内のEXEでx64を、x86フォルダー内のEXEでx86/WoW64を測定します。異なるアーキテクチャのEXEを混ぜないでください。

## 2. 標準・DYNAMICBASE無効・リトライ測定

PowerShellで各フォルダーへ移動し、以下を実行します。

```powershell
.\SbxStateAslrSpike.exe `
  .\SbxStateTestT1.exe `
  .\aslr-x64.json `
  --runs 20 `
  --retry-limit 20 `
  --fixed-target .\SbxStateTestT1NoAslr.exe
```

x86フォルダーでは出力名を`aslr-x86.json`に変えて同様に実行します。デフォルトでも20回ですが、上記では値を明示しています。ツールは主要9アドレス（EXE、ntdll、kernel32、user32、PEB、メインスレッドTEB、スタック上端/下端、既定ヒープ）と、各起動時点のロード済み全モジュールの名前・ベースアドレスを記録します。モジュール一覧を含む全配置が最初の通常起動と一致した回数を判定します。

- **normal**：通常ビルドの20回分の配置。最初の回と全アドレスが一致した回数を記録。
- **dynamicbase_disabled_build**：元ファイルを変更せず、`/DYNAMICBASE:NO`で別途リンクしたテストEXEの20回分。
- **retry_against_first_normal_layout**：通常ビルドを最大20回まで起動し、最初の通常起動で得た全アドレス配置と一致するまで再試行した結果。

出力されたJSONはそのまま保存してください。ツールが異常終了した場合も、画面に表示されたエラーとJSONが作成されていればそのファイルを返してください。20回の測定は数分かかる場合があります。

## 3. テスト対象アプリ（任意）

これらは後続の復元エンジン用に用意した簡単なテスト対象であり、現時点では凍結・復元機能を持ちません。

```powershell
# T1：単一スレッドのカウンター。Ctrl+Cで終了
.\SbxStateTestT1.exe

# T2：カウンターを指定ファイルへ追記。Ctrl+Cで終了
.\SbxStateTestT2.exe --file .\t2-append.log

# T3：単純な編集ボックスGUI。ウィンドウを閉じて終了
.\SbxStateTestT3.exe
```

## 4. MoveImages=0（任意・高度な検証のみ）

この条件はシステム全体に影響し、再起動を要します。**使い捨てVMのスナップショットを作成し、管理者権限で操作できる場合に限ってください。** レジストリの元の値（値が存在しない場合も含む）を記録してから、検証VMに限り次の値を設定して再起動します。

```powershell
$path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
Get-ItemProperty -Path $path -Name MoveImages -ErrorAction SilentlyContinue
New-ItemProperty -Path $path -Name MoveImages -PropertyType DWord -Value 0 -Force
Restart-Computer
```

再起動後、上記と同じ計測を実行します。終了したら、記録しておいた元の値に戻してください。もともと値が存在しなかった場合だけ、次を実行してから再起動します。

```powershell
Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' `
  -Name MoveImages -ErrorAction SilentlyContinue
Restart-Computer
```

元の値が存在した場合は削除せず、その値に戻します。元の状態が不明、復帰できない、またはVMスナップショットがない場合は、この検証を行わないでください。

## 5. 返してほしい結果

x64とx86それぞれについて、JSONファイルと次の情報を共有してください。

```text
Windowsの版／ビルド番号:
Sandboxie-Plusは未インストール（該当する場合）:
測定アーキテクチャ: x64 / x86-WoW64
normal の matching_first_sample / runs:
dynamicbase_disabled_build の matching_first_sample / runs:
retry の matching_trials / runs、retry_limit:
MoveImages=0: 未実施 / 実施（使い捨てVM）
起動エラーや気づいた点:
```

CIのスモーク計測結果はツールが正しく起動・実行できるかの確認であり、実機の20回測定結果の代わりにはなりません。G1〜G4およびメモリ復元の可否は、別途テストアプリで復元エンジンを実装・検証するまで未判定です。
