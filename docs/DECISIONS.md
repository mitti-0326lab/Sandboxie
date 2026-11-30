# 実装判断と未解決事項

## 採用した作業基準

- ローカル作業ブランチ: `custom/sbxstate`
- 上流: `sandboxie-plus/Sandboxie` の `master`、HEAD `e68df2f9564c396c749dbaf122b6fb3735a439c1`（2026-11-27）
- 公式リリースページで確認できる最新リリース表示は v1.19.1 / 5.74.1 だが、ユーザーが実際に使っているSandboxie-Plusの版は未確認。実機版との互換性を保証するものではない。
- 最初に試した `v5.40.1` タグは2020年のSandboxie Classicコードで、SandManを含まないため破棄し、現行masterを作業基準に変更した。
- GitHub専用連携CLIはアカウント `mitti-0326lab` として利用。公開フォーク [mitti-0326lab/Sandboxie](https://github.com/mitti-0326lab/Sandboxie) の `custom/sbxstate` にpush済み。Tier A修正を含む最新のWindows x64/x86 Configure・Build・CTest・Probe自己試験・CLI smoke test成功runは[46457657450](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46457657450)。このrunでは`D:PAI`のルートDACL一致、子ファイルへの継承ACE、非継承ACEが子へ漏れないことを確認した。メモリ取得の既知マーカー・ゼロページ・`CONTEXT`・modules/handles一覧・上限制御と`.sbxstate`往復は[run 46447049512](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46447049512)で成功。PE配置メタデータは[run 46438612850](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46438612850)、ASLR JSON v2の全モジュール一覧は[run 46436169680](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46436169680)で成功。Probeは子終了と作業ディレクトリ削除を検査し、失敗はJSON/stderrと終了コードに反映する。

## 実装範囲

今回作成したものは、Sandboxie非依存のC++17 Tier Aアーカイブ基盤です。

- `sbxstate/` に静的ライブラリ `libsbxstate`、CLI `SbxState`、CMakeビルドとテストを追加。
- `.sbxstate` と `.sbxbase` の独自コンテナをZstandardフレームで圧縮し、`manifest.json`、`target.json`、`box/` のエントリを格納。
- SHA-256、コンテナ版数、厳密なmanifest JSONと実エントリの照合、パストラバーサル、重複／衝突パス、不可能なファイル階層、Windows予約・禁止名、symlink/reparse point、上限超過を検査。
- 出力一時ファイルは排他的に作成し、上書きしないrenameで確定。展開先はPOSIXでは0700、Windowsでは所有者専用の保護ACLを持つ一時ディレクトリとし、各ファイルを排他的・no-followで作成する。検証後にのみ新しい出力先へ原子的に移し、既存先は上書きしない。
- `target.json`はpack時・verify/extract時の双方でUTF-8のJSONオブジェクトとして構文検証。pack/verifyの合計非圧縮サイズ制限にはmanifestとtargetも含める。POSIX上でもUnicode対応ロケールでWindows互換の大小文字衝突を照合し、必要なロケールがない場合は非ASCIIパスをfail-closedで拒否する。
- Windows x64/x86用のActionsワークフローと、LinuxローカルのCTestを追加。
- Step 2の先行作業として、Windows向けASLRスパイクCLI、単一スレッドT1/T2、GUI T3のテスト対象、`/DYNAMICBASE:NO`専用T1を追加。計測結果は主要9アドレスと全ロード済みモジュール名・ベースアドレスを含むJSON v2。CIでは短い計測スモークを実行し、通常版／`/DYNAMICBASE:NO`版の各サンプルのモジュール一覧も検証する。x86/x64それぞれの成果物にツールとターゲットを含める設定にした。20回の実機測定は未実施で、結果は`docs/SPIKE_RESULT.md`と`docs/USER_TEST_STEP2_SPIKE.md`に記録。
- 既存アーカイブAPIの回帰テストとして、既存pack出力が拒否され内容が保たれること、破損アーカイブの展開失敗後に出力先と一時ディレクトリが残らないことを追加。
- 2026-12-01にLinux ReleaseビルドとCTest（1/1）を再通過。既存の日本語ファイル名・上限・権限・Windows互換パスの回帰テストに加え、Tier Aの暗黙親ディレクトリ復元、検証間のアーカイブ差し替え拒否、公開失敗後のロールバック、ロールバック失敗時のバックアップ／ステージ保持、cleanup失敗の報告をテスト専用失敗注入で検証。
- Windows Actions run [46429101159](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46429101159) でx86/x64双方のConfigure、Build、CTest、CLI smoke testが成功。x64側はT1の既知マーカーとPAGE_NOACCESS未読ページの正確なoffset/size、通常サイズ上限と総走査数上限の拒否・一時領域除去、取得メモリの`.sbxstate` pack/verify/extract往復を検証。x86側はx64 Windows上のWoW64対象を出力前に拒否する経路を検証。これはCIランナー上のコードレベル試験であり、ネイティブx86 Windowsや実ボックスの検証ではない。
- 2026-11-30にWindows用の限定的メモリ取得試作を段階拡張。指定した同一ユーザー／同一セッションのプロセスを一時停止し、合計最大2 GiB・領域メタデータ1万件・100万走査領域・スレッド／モジュール各4096件までを上限として、コミット済み`MEM_PRIVATE`、書き込み可能なコミット済み`MEM_IMAGE`、コミット済み`MEM_MAPPED`のバイト内容を取得して`regions.json`と領域バイナリを新規所有者保護ディレクトリへ公開する。完全に読み取れたゼロページの範囲を記録し、ファイルシステムが対応すればスパースファイルで省略する。予約`MEM_PRIVATE`と読み取り専用`MEM_IMAGE`は分類・属性のみ記録し、`MEM_IMAGE`はモジュールパス・PEタイムスタンプ・SizeOfImageも記録する。停止中の全スレッドについてAgentと同じビット数の`CONTEXT_ALL`をバイナリ保存し、TEB・スタック範囲・フラグを`threads.json`に記録する。`modules.json`にはロード済み各イメージのベース・名前・パス・タイムスタンプ・SizeOfImageを保存する。AVX等のXSTATEとWoW64ネイティブ側コンテキストは保存しない。`MEM_MAPPED`は共有性を維持せず、ファイル／名前付きセクションの再オープン性も保証しない。x64 Windows上で32-bit AgentからWoW64対象を取得する場合は安全のためfail-closedで拒否する。Windows CI [run 46442810440](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46442810440)でx64のゼロページ、各メモリ領域マーカー、thread context、modules.json、アーカイブ往復、およびx86/x64のBuild/CTest/Probe/CLIを検証した。ハンドル保存・配置照合・復元は未実装で、`restore_ready:false`。
- Windowsのメモリ取得に、`SystemExtendedHandleInformation`から対象プロセスのハンドル一覧を制限付きで取得し、複製ハンドルをワーカースレッドで照会して`handles.json`に型・名前・File位置・状態コードを保存する試作を追加。既定4096件、システム表256 MiB、1ハンドル1秒・全体30秒の経過時間予算とし、照会不完全は明示する。レビューで全体予算の適用漏れが見つかったため、システム表の取得後確認・全エントリ走査・残り時間内のワーカー待機を追加。同期NTシステム表照会は強制中断できず、停止しない個別ワーカーを検出したら同一プロセスでの以後の取得を無効化し、リーク累積を防ぐ。タイムアウト修正を含むWindows CI [run 46447049512](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46447049512)はx86/x64ともBuild・CTest・Probe・CLI smoke testが成功。ハンドル復元は未実装で`restore_ready:false`を維持。
- Tier A復元の独立CLIプロトタイプを追加。アーカイブを全件検証し、二度目の解析で`box/`のみ一時展開して種別・件数・サイズ・パス・ハッシュを比較する。既存ルートはDACL適用前の所有者専用ステージとして検証・展開し、同階層`.sbxbak-*`退避後にステージを原子的に公開してから、元ルートDACL（保護状態を含む）またはPOSIX rwxを適用する。適用失敗は旧ボックスへロールバックし、ロールバック不能時のバックアップ／ステージ位置とcleanup失敗をエラーに含める。暗黙の親ディレクトリも容量見積もりへ加算する。テスト専用ライブラリだけに公開・権限・ロールバック・cleanup・アーカイブ差し替え注入を含めた。`memory/`とプロセス起動は対象外。プロセス停止・Hiveアンロードのフラグは呼び出し側の申告で、実状態を検出しない。ファイル単位ACL、ADS、ハードリンク、タイムスタンプ、属性は保存せず、Sandboxie設定／FileRootPath・サービス・SandManには未接続。
- WindowsのDACL適用は旧式`SetFileSecurityW`から`SetNamedSecurityInfoW`へ変更した。Microsoft資料は後者の継承ACE伝播を明記し、Microsoft Q&Aの再現では前者が`SE_DACL_AUTO_INHERITED`を落とし子へ伝播しないのに対し、後者は保護＋自動継承を保持して子ACEも更新する。Windows CI fixtureは`D:PAI`を事前確認し、適用後の完全なルートSDDLと子ACEの意味を検査する。
- Step 4のRegistry Onlyプリミティブを追加。通常ディレクトリとその全親のsymlink/reparse pointを拒否し、`RegHive`・`RegHive.LOG*`だけを同階層の所有者専用`.sbxbak-registry*`へno-replace renameする。空き容量、合計サイズ、既定20世代の上限を事前確認し、世代は自動削除しない。部分移動失敗時はロールバックし、復旧APIは既存hiveを上書きせず、同じ親の対応バックアップからのみ戻す。Linux Release CTestで前提拒否、対象ファイル限定、大小文字を無視したLOG選別、二件目移動失敗後のrollback注入、バックアップ保持、世代上限、上書き拒否、復旧往復、root／entry symlink拒否を確認した。Windows Actions [run 46461428431](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46461428431)ではx86/x64双方のBuild・CTest・Probe・CLI smoke testが成功し、使い捨てダミーフォルダーで退避・世代上限拒否・復旧往復を確認した。Sandboxieプロセス停止・Hiveアンロード実状態は検査せず、設定取得・SandMan UIにも未接続のため、使い捨てテストフォルダー専用。
- SandManの既存API・UI・レジストリハイブ経路については `docs/ANALYSIS.md` を参照。

## 未実装・未検証

- SandManのFreeze/Restore向け右クリックメニュー、ターゲット選択、プロセス追跡、Agent IPC、進捗UIとの接続は未実装。`SbieView`には既存Explorer起動失敗時および「Standard Applications」から選べる、`FileRoot\drive`配下の`.exe`起動ランチャーのみ追加した。これはWindowsで未ビルド・未実行で、凍結・復元・停止確認機能ではない。
- ASLRスパイク計測プログラムは追加したが、Windows実機のx64／x86それぞれ20回の測定は未実施。記録対象は主要9アドレスと各起動時点のロード済み全モジュール名・ベースアドレスであり、全スレッド・モジュールパス等の保存やメモリ復元の成立を証明しない。
- `restore-tier-a`とRegistry Only CLIは既存ディレクトリに対する試作だが、Sandboxieサービスにプロセス終了を命じたり、RegHiveのアンロードを待ったり、設定からFileRootPathを解決したりはしない。確認フラグは呼び出し側の申告にすぎず、実ボックスに対するFreeze/Restore/Reset操作として扱ってはならない。
- baselineは名前・メモ付き`.sbxbase`世代を保存し、Windowsでは最終パスの正規化・case-insensitive識別とstore内OS lockにより、別名パスや並行保存による世代上限回避を防ぐ。`reset-to-baseline`は適用時にも同じ読み込みでBaseline種別を要求し、検証後のState archive差し替えを拒否する。Tier Aで`box/`だけを適用し、直前のボックス全体を兄弟`.sbxbak-*`へ保持する。Linux CTest・CLI・並行保存smoke、およびWindows x86/x64 [run 46467054464](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46467054464)のBuild・CTest・Probe・CLI smokeが成功し、case-alias拒否、baseline metadata・上限・巻き戻し・backup保持を確認した。危険操作の確認UI、世代一覧・選択UI、Sandboxie実状態確認、実ボックスのReset連携は未実装。
- Windows CI [run 46455928863](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46455928863)では元ルート`D:PAI`に対して復元後`D:P`となり失敗した。`SetNamedSecurityInfoW`への変更後、実装内で自動継承bitまで厳密比較する追加assertがWindows CTestで失敗したため、その条件はCIの実SDDL比較へ移し、実装では保護bitを確認する形に修正した。[run 46457657450](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46457657450)はx86/x64ともBuild・CTest・Probe・CLI smoke testが成功し、ルートDACLの`D:PAI`一致と子ACE伝播を確認。[run 46461428431](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46461428431)ではRegistry Onlyの退避・世代上限・復旧往復が成功し、最新[run 46467054464](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46467054464)ではbaseline追加を含むx86/x64 Build・CTest・Probe・CLI smoke testも成功した。これらはGitHub Actions上のコードレベル試験で、Windows実機、Sandboxie内の権限・ファイルロック・Hiveアンロード、既存SandManとのエンドツーエンド動作を確認するものではない。
- アーカイブはファイル単位ACL、NTFS代替データストリーム、ハードリンク、タイムスタンプ、属性を保存しない。Tier Aでは非公開ステージを公開し、その後に置換前ルートのDACL（Windows、保護・自動継承状態。`SetNamedSecurityInfoW`で継承ACEを子へ伝播）またはrwxモード（POSIX）を適用する。失敗時のバックアップ／ステージ保持とcleanup報告は失敗注入でLinux確認済みだが、Windowsでの失敗注入は未確認。レジストリhiveの論理的一貫性も保証しない。packはファイルシステムsnapshotではなく、Windowsの検査・rename・展開・cleanupもハンドル相対操作で一貫して固定されていないため、非協調プロセスによる同時rename/reparse差し替えへの完全なTOCTOU耐性はない。対象ディレクトリと全祖先を信頼できるユーザーだけが書き込み可能にし、処理中は他プロセスが変更しない使い捨てテストコピーに限ること。実ボックス適用前にはhandle-relative操作層と競合試験が必要。
- メモリ取得のWindows CIはコードレベル回帰を確認するもので、実機・Sandboxie実ボックス検証ではない。現在はコミット済み`MEM_PRIVATE`、書き込み可能な`MEM_IMAGE`、コミット済み`MEM_MAPPED`の内容、完全に読めたゼロページ、同じビット数の通常`CONTEXT_ALL`、ロード済みモジュール一覧、ベストエフォートの`handles.json`を保存する。型・名前・File位置の既知ハンドル試験とタイムアウト修正を含むWindows x86/x64 CI [run 46447049512](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46447049512)は成功した。XSTATE/AVXとWoW64ネイティブ側コンテキストは含まれず、mapped共有性も維持しない。ハンドル復元、ブートID・環境ブロック、配置照合、メモリ／スレッド復元は未実装。ディスクのTier Aは未統合のプロトタイプで、x64 Windows上の32-bit AgentによるWoW64取得は安全のため拒否する。G1〜G4は未実施で、取得データは復元に使えず、Sandboxie実ボックスで有効化しない。

## 安全ゲート

1. Tier Aの上書き相当操作は試験フォルダーだけを対象とし、実行前に旧ディレクトリを同階層`.sbxbak-*`へ移動する。バックアップ世代の自動削除はしない。
2. `ExtractArchive`の出力先は存在しないパスに限定し、既存先は拒否する。
3. 実ボックス復元の前提として、独立した停止・Hiveアンロード検出、Sandboxie設定からのFileRootPath照合、失敗注入とロールバック検証、直前バックアップ世代管理、SandMan連携、Windows実機テストが必要。Tier Aの確認フラグは安全証明ではない。
4. ドライバおよび`Sandboxie/core/drv`、`SbieDll.dll`は変更していない。
