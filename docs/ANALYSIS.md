# Sandboxie Plus / SandMan 実装調査（Step 1）

調査対象は `custom/sbxstate`、HEAD `e68df2f9564c396c749dbaf122b6fb3735a439c1`（提示された2026-11-27時点のmaster浅いチェックアウト）です。以下は対象コードを確認した範囲の記録であり、ソース変更やビルド実行はしていません。各項目の根拠は `相対パス:行` で示します。

## 1. ビルド構成・ワークフロー・プロジェクト

- CIの現行ビルド入口は `.github/workflows/main.yml`。Windows 2022上で、CoreのWin32 DLL/service、x64 Core、x64 driverを別々にMSBuildし（117–124）、Qt6 x64を用意してPlusを `SandboxiePlus\qmake_plus.cmd x64 build_qt6` でビルドする（142–166）。その後SbieShellとSandboxieToolsをMSBuildし、成果物のmergeとInstaller assets収集へ進む（168–210）。
- Core solutionには少なくともserviceとStart.exeのプロジェクト定義がある（`Sandboxie/Sandbox.sln:6–17`）。CIはさらに `Sandboxie/SandboxDll.sln` と `Sandboxie/SandboxDrv.sln` を個別のビルド入口としている（`.github/workflows/main.yml:117–124`）。
- QtビルドスクリプトはQSbieAPIをqmake/Jomでビルドした後にSandManをビルドする。Qtのmajor versionに応じて `SandMan.qc.pro` または `SandMan-Qt6.qc.pro` を選択する（`SandboxiePlus/qmake_plus.cmd:115–136`）。Qt6 projectは `TEMPLATE=app`, `TARGET=SandMan`（`SandboxiePlus/SandMan/SandMan-Qt6.qc.pro:2–6`）で、QSbieAPI projectは `TEMPLATE=lib`, `TARGET=QSbieAPI`（`SandboxiePlus/QSbieAPI/QSbieAPI.qc.pro:2–4`）。
- 独立して編集・ビルドされる構成で、Plus UIだけの変更なら通常の変更点はSandMan/QSbieAPI側である。ただし、プロセス通知やsandbox境界・kernel処理を変える要件ならCore/service/driver側のプロトコルに踏み込む必要性を別途評価する。

## 2. SandManのボックス右クリックメニューとExplorer起動

- SandManのボックス／プロセス一覧は`QTreeView`で、`Qt::CustomContextMenu`を使い`OnMenu`へ接続する（`SandboxiePlus/SandMan/Views/SbieView.cpp:49–50, 103–108`）。選択がboxなら `m_pMenuBox` をpopupする（同: `846–864`）。
- 現行メニューの「Run」には通常アプリ・標準アプリ群があり、Explorerは「Standard Applications」配下の「Windows Explorer」（`SandboxiePlus/SandMan/Views/SbieView.cpp:186–218`）。box操作には「Terminate All Programs」「Delete Content」があり、「Box Content」配下に「Browse Files」「Explore Content」「Open Registry」がある（同: `220–234`）。従って通常のbox右クリックUIにExplorer起動・内容削除・プロセス終了・レジストリ閲覧の既存経路がある。
- Explorerアクションは `RunStart(box名, "explorer.exe /e,::{20D04FE0-3AEA-1069-A2D8-08002B30309D}")` を呼ぶ（`SandboxiePlus/SandMan/Views/SbieView.cpp:1497–1511`）。`CSbieAPI::RunStart` は `/box:<名前>` を加え、`GetStartPath()`（`Start.exe`）を起動する（`SandboxiePlus/QSbieAPI/SbieAPI.cpp:1104–1142, 1183–1186`）。
- 注意：この「Windows Explorer」アクションは、box内Explorer.exeを起動するための既存UIであり、ホストExplorerのbox右クリックメニューやExplorer shell extensionとは別機能。

## 3. プロセス一覧・開始通知・PID／パス／コマンドライン取得

- プロセス一覧更新はdriver API `API_ENUM_PROCESSES`でPID配列を取得し（`SandboxiePlus/QSbieAPI/SbieAPI.cpp:1517–1538`）、既知boxのprocess mapを更新する。新規PIDは `UpdateProcessInfo` でbox名等を補完し、boxの一覧へ追加する（同: `1541–1594`）。終了PIDをterminated扱いにし、空になったboxを `BoxClosed` とする処理もある（同: `1596–1628`）。
- PID単位の詳細API `GetProcessInfo` はserviceへ `MSGID_PROCESS_GET_INFO` を送り、要求する情報クラスに応じて親PID、process flags、suspended状態、image path、command line、working directoryを受け取る（`SandboxiePlus/QSbieAPI/SbieAPI.cpp:1740–1771`）。`CBoxedProcess::InitProcessInfo` は対象PIDを渡してこのAPIを呼び、image path／command line等を自身のフィールドに格納する（`SandboxiePlus/QSbieAPI/Sandboxie/BoxedProcess.cpp:225–246`）。従って一覧に必要なPID・path・command lineを既存user-mode APIから取得可能。
- 開始通知はdriver `process.c` が `MSG_1399` を作り、`new_proc->image_path`、box名、親PID、`Process_GetCommandLine(ParentId)` の結果を通知データに積む（`Sandboxie/core/drv/process.c:1486–1515`）。QSbieAPIはMessage 1399を `ProcessBoxed(ProcessId, Path, Box, ParentId, CmdLine)` signalへ変換する（`SandboxiePlus/QSbieAPI/SbieAPI.cpp:2635–2639`、signal宣言は同 `SbieAPI.h:211–217`）。SandMan固有APIのoverrideは基底処理へ委譲する（`SandboxiePlus/SandMan/SbiePlusAPI.cpp:68–71`）。
- **コマンドライン通知の注意点**：driver通知ペイロードは実コード上 `Process_GetCommandLine(ParentId)` を積んでいる（`Sandboxie/core/drv/process.c:1504–1512`）。一方、受信側はその値を `CmdLine` として扱う（`SandboxiePlus/QSbieAPI/SbieAPI.cpp:2635–2638`）。したがって通知payloadのCmdLineだけを新規プロセス自身のcommand lineと見なすのは根拠不足。対象PID自身の情報は、上記 `GetProcessInfo(ProcessId, ...)` 経路で取得するのがソース上の確実な方法である。`OnProcessBoxed` はPIDをmapに作成・登録し、空フィールドに通知由来Path/CmdLineを補完する（同: `2661–2721`）。
- つまり開始イベントと一覧照会の双方が既にあり、開始の低遅延反映＋一覧refreshをユーザー空間で構成できる。driverの通知構造を改変しなくても、対象PIDの属性情報APIを利用できる。ただし、通知CmdLine値そのものを使う条件は満たすと断定できない。

## 4. FileRootPath／KeyRootPath／RegHive配置

- driverはboxごとの既定値として `L"\\??\\%SystemDrive%\\Sandbox\\%USER%\\%SANDBOX%"`、`L"\\REGISTRY\\USER\\Sandbox_%USER%_%SANDBOX%"` を定義し、`IpcRootPath`も別に設定する（`Sandboxie/core/drv/box.c:275–282`）。設定値がなければ既定値を使い、BoxRootFolder互換経路を含めて文字列を展開して `box->file_path` を決める（同: `291–323`）。KeyRootPathも値を読み、なければ既定値を展開して `box->key_path` とする（同: `345–359`）。
- UI側の設定画面もFileRootPath／KeyRootPathの既定テンプレートを持つ（`SandboxiePlus/SandMan/Windows/SettingsWindow.cpp:1602–1609`）、advanced optionsでは「Sandbox file system root」「Sandbox registry root」として扱う（`SandboxiePlus/SandMan/Windows/OptionsAdvanced.cpp:79–80`）。
- QSbieAPIはdriverのQueryBoxPathからfile/key/IPC pathを取得し、`CSandBox`へ登録する（`SandboxiePlus/QSbieAPI/SbieAPI.cpp:1680–1701`）。CSandBoxの `GetFileRoot()` は `m_FilePath`、`GetRegRoot()`は`m_RegPath`を返す（`SandboxiePlus/QSbieAPI/Sandboxie/SandBox.h:47–48`）。
- Registry hiveファイルは `key.c` の `Key_MountHive` がファイル名 `\RegHive` を使い、boxのfile pathに連結している（`Sandboxie/core/drv/key.c:629–656`）。service MountManagerのコメントも、box同定にKeyRootPathを用い、`[FileRootPath]\RegHive`との一致をdriverが要求する旨を明示する（`Sandboxie/core/svc/MountManager.cpp:1227–1236`）。よってRegHiveはKeyRootPathの配下ではなく、FileRootPath直下の `RegHive` ファイルである。
- SandBox data-file listではRegHiveがrequired、RegPaths.datとFilePaths.datがoptionalとされる（`SandboxiePlus/QSbieAPI/Sandboxie/SandBox.cpp:402–416`）。

## 5. Start.exeによるbox内起動

- QSbieAPIの `RunStart` はflagsに応じた引数を組み立て、box名がある場合 `/box:<BoxName>` を引数へ加え、Start.exeを起動する（`SandboxiePlus/QSbieAPI/SbieAPI.cpp:1104–1142`）。Start.exeの実行パスはSbieのインストールpath配下（`GetStartPath()`、同 `1183–1186`）。
- Start.exeは `/box:` 後の文字列をbox名として検証・`BoxName`へコピーする（`Sandboxie/apps/start/start.cpp:500–547`）。最後に `RestartInSandbox` が現在の作業ディレクトリ等を引数へ含め、`SbieDll_RunSandboxed(BoxName, cmd, dir, ...)` を呼ぶ（同: `2640–2693, 2718–2722`）。これは同じStart.exeの処理を経由して対象コマンドを指定boxで実行する既存経路。
- 他のユーザー空間呼び出し経路 `CSbieAPI::RunSandboxed` は `MSGID_PROCESS_RUN_SANDBOXED` リクエストをserviceへ送り、command、working directory、environmentを載せる（`SandboxiePlus/QSbieAPI/SbieAPI.cpp:2035–2095`）。既存のStart.exe／service起動入口があるため、起動要求だけのためにdriver変更が必要とは読み取れない。

## 6. 全プロセス終了・ボックス内容削除・RegHive解放

- box右クリックの「Terminate All Programs」は各boxの `TerminateAll()` を呼ぶ（`SandboxiePlus/SandMan/Views/SbieView.cpp:2034–2049`）。QSbieAPIは `MSGID_PROCESS_KILL_ALL` とbox名をserviceへ送り、session指定は `-1`（現在セッションに解決）とする（`SandboxiePlus/QSbieAPI/SbieAPI.cpp:1851–1867`）。serviceの `KillAllHandler` はbox/sessionを検証して `KillAllHelper` を呼ぶ（`Sandboxie/core/svc/ProcessServer.cpp:248–314`）。Helperはbox内PIDを列挙し、個別killを繰り返す（同: `323–374`）。
- 「Delete Content」ではGUIが確認後 `DeleteBoxContent(..., eCleanUp, ...)` を呼ぶ（`SandboxiePlus/SandMan/Views/SbieView.cpp:1971–2032`）。この関数は明示モードなら先に `pBox->TerminateAll()` とprocess refreshを行う（`SandboxiePlus/SandMan/SandMan.cpp:2566–2575`）。非同期削除経路でも `DeleteContentAsync` が終了要求を出し、終了後 `CCleanUpJob` が `CleanBox()` を実行する（`SandboxiePlus/SandMan/SbiePlusAPI.cpp:913–931`、`SandboxiePlus/SandMan/BoxJob.cpp:11–27`）。
- `CleanBox()`はNeverDeleteを拒否し、active process countが0であることを確認後、boxのfile root (`m_FilePath`)を再帰削除する `CleanBoxFolders` へ渡す（`SandboxiePlus/QSbieAPI/Sandboxie/SandBox.cpp:208–223, 255–273`）。従ってFileRoot直下RegHiveもファイルツリー削除対象に含まれる。ただしこの削除を安全に行うためのHive unloadは別のservice/driver通知経路。
- 最終プロセス終了時のRegistry unload通知は `DriverAssist::UnmountHive` で処理される。対象PID終了を待ち、boxのprocess countが0になるまで再試行してから（`Sandboxie/core/svc/DriverAssist.cpp:734–794`）、`SbieApi_GetUnmountHive`でregistry rootを得て `NtUnloadKey` を試行し、成功時はMountManagerへroot/image mount releaseを伝える（同: `804–845`）。MountManagerの設計コメントはKeyRootPathと `FileRootPath\RegHive` の組を明示する（`Sandboxie/core/svc/MountManager.cpp:1227–1236`）。
- 別のlegacy Start.exe削除処理では、sandbox folderを `__Delete_<box>_<timestamp>` にrenameし（`Sandboxie/apps/start/delete.cpp:370–476`）、phase 2で各boxの `DeleteCommand` または既定 `rmdir /s /q "%SANDBOX%"` を実行する（同: `545–562, 570–655`）。これはSandManの `CleanBox()` 経路とは別なので、両者を同一処理と扱わない。

## 判定（調査範囲内）

| 調査対象 | 現行コードで確認できたこと | 条件充足／制約 |
|---|---|---|
| ボックス右クリック | box menu、box内Explorer起動、全プロセス終了、内容削除が既存実装 | 既存SandManと同じ意味の操作を再利用する条件は充足。具体的に異なるUI／独立プロセスの要求はこのStepの情報だけでは評価できない |
| プロセス一覧・開始検知 | PID列挙、PID別詳細取得、ProcessBoxed開始signalがある | PID/path/cmdline表示に使えるuser-mode経路あり。driver通知のCmdLineフィールド単独では不正確な可能性が明白。対象PIDの詳細取得を使うこと |
| root／RegHive | FileRootPath、KeyRootPathは別のroot。RegHiveはFileRootPath直下 | FileRootPathをデータ領域として扱う既存構成と整合。KeyRootPathだけからRegHiveのファイル位置を組み立てるのは誤り |
| box内起動 | SandMan／QSbieAPIからStart.exe経由でbox内起動可能 | 既存の起動要求に新driver APIは不要と判断できる |
| 終了／削除／Hive解放 | service kill、file root再帰削除、最後のprocess時にregistry rootをunloadする経路がある | 既存シーケンスを再利用するならdriver改修は不要と判断できる範囲。ただし削除対象・通知payload・同期順序を独自実装する要件では、ここで確認したコードだけでは安全性を保証できない |

**driver変更要否の結論**：提示された6項目を既存API／service／通知／清掃処理の再利用で実現する範囲では、driver変更は不要と判断できる。根拠はPID列挙・詳細取得、process-start notification、kill-all、Start.exe起動、Hive unloadがそれぞれ既に接続されていること。例外は「開始通知payloadのcmdlineを対象process自身の値として直す」等、driver通知データそのものの意味を変える場合であり、この修正要否は製品仕様の受入条件次第で、単なる既存UIの再利用とは別判断となる。

## 未確認事項・調査境界

- 指定された6項目をソース実装で調査した。別途の詳細仕様書や受入条件本文はこの作業依頼内に含まれていないため、上表の「条件」は6項目に明記された機能の可用性に限定する。
- Windows実機での実行・競合・ファイルロック・権限差・全アーキテクチャでのビルドは未検証。特にregistry hive unloadとrecursive deleteの実行時順序・エラー回復の保証は静的調査からは断定しない。
