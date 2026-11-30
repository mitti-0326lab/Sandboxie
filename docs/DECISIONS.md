# 実装判断と未解決事項

## 採用した作業基準

- ローカル作業ブランチ: `custom/sbxstate`
- 上流: `sandboxie-plus/Sandboxie` の `master`、HEAD `e68df2f9564c396c749dbaf122b6fb3735a439c1`（2026-11-27）
- 公式リリースページで確認できる最新リリース表示は v1.19.1 / 5.74.1 だが、ユーザーが実際に使っているSandboxie-Plusの版は未確認。実機版との互換性を保証するものではない。
- 最初に試した `v5.40.1` タグは2020年のSandboxie Classicコードで、SandManを含まないため破棄し、現行masterを作業基準に変更した。
- GitHub専用連携CLIはアカウント `mitti-0326lab` として利用。公開フォーク [mitti-0326lab/Sandboxie](https://github.com/mitti-0326lab/Sandboxie) の `custom/sbxstate` にpush済み。最新のWindows x64/x86 Configure・Build・CTest・Probe自己試験・CLI smoke test成功run: [46447049512](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46447049512)。x64メモリ試験ではprivate/image/mapped各既知マーカー、ゼロページ範囲、スレッド`CONTEXT`、`modules.json`、`handles.json`の既知ファイル名・位置7、ハンドル上限拒否、全データの`.sbxstate`往復を検査し、mapped共有警告も確認した。PE配置メタデータは[run 46438612850](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46438612850)、ASLR JSON v2の全モジュール一覧は[run 46436169680](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46436169680)で成功。Probeは子終了と作業ディレクトリ削除を検査し、失敗はJSON/stderrと終了コードに反映する。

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
- 2026-11-30にLinux Releaseビルド、CTest（1/1）、日本語ファイル名を含むpack/verify/extract往復、0700展開先、既存展開先の拒否を確認。manifest版数・上限、target JSON構文、pack/verify合計サイズ一致、走査権限エラー、Windows禁止名・ASCII/非ASCII大小文字衝突、不可能なファイル階層の回帰テストも通過。
- Windows Actions run [46429101159](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46429101159) でx86/x64双方のConfigure、Build、CTest、CLI smoke testが成功。x64側はT1の既知マーカーとPAGE_NOACCESS未読ページの正確なoffset/size、通常サイズ上限と総走査数上限の拒否・一時領域除去、取得メモリの`.sbxstate` pack/verify/extract往復を検証。x86側はx64 Windows上のWoW64対象を出力前に拒否する経路を検証。これはCIランナー上のコードレベル試験であり、ネイティブx86 Windowsや実ボックスの検証ではない。
- 2026-11-30にWindows用の限定的メモリ取得試作を段階拡張。指定した同一ユーザー／同一セッションのプロセスを一時停止し、合計最大2 GiB・領域メタデータ1万件・100万走査領域・スレッド／モジュール各4096件までを上限として、コミット済み`MEM_PRIVATE`、書き込み可能なコミット済み`MEM_IMAGE`、コミット済み`MEM_MAPPED`のバイト内容を取得して`regions.json`と領域バイナリを新規所有者保護ディレクトリへ公開する。完全に読み取れたゼロページの範囲を記録し、ファイルシステムが対応すればスパースファイルで省略する。予約`MEM_PRIVATE`と読み取り専用`MEM_IMAGE`は分類・属性のみ記録し、`MEM_IMAGE`はモジュールパス・PEタイムスタンプ・SizeOfImageも記録する。停止中の全スレッドについてAgentと同じビット数の`CONTEXT_ALL`をバイナリ保存し、TEB・スタック範囲・フラグを`threads.json`に記録する。`modules.json`にはロード済み各イメージのベース・名前・パス・タイムスタンプ・SizeOfImageを保存する。AVX等のXSTATEとWoW64ネイティブ側コンテキストは保存しない。`MEM_MAPPED`は共有性を維持せず、ファイル／名前付きセクションの再オープン性も保証しない。x64 Windows上で32-bit AgentからWoW64対象を取得する場合は安全のためfail-closedで拒否する。Windows CI [run 46442810440](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46442810440)でx64のゼロページ、各メモリ領域マーカー、thread context、modules.json、アーカイブ往復、およびx86/x64のBuild/CTest/Probe/CLIを検証した。ハンドル保存・配置照合・復元は未実装で、`restore_ready:false`。
- Windowsのメモリ取得に、`SystemExtendedHandleInformation`から対象プロセスのハンドル一覧を制限付きで取得し、複製ハンドルをワーカースレッドで照会して`handles.json`に型・名前・File位置・状態コードを保存する試作を追加。既定4096件、システム表256 MiB、1ハンドル1秒・全体30秒の経過時間予算とし、照会不完全は明示する。レビューで全体予算の適用漏れが見つかったため、システム表の取得後確認・全エントリ走査・残り時間内のワーカー待機を追加。同期NTシステム表照会は強制中断できず、停止しない個別ワーカーを検出したら同一プロセスでの以後の取得を無効化し、リーク累積を防ぐ。タイムアウト修正を含むWindows CI [run 46447049512](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46447049512)はx86/x64ともBuild・CTest・Probe・CLI smoke testが成功。ハンドル復元は未実装で`restore_ready:false`を維持。
- Tier A復元の独立CLIプロトタイプを追加。アーカイブを全件検証し、2回目の解析で`box/`のみ一時展開して検証結果の種別・件数・サイズ・パス・ハッシュを比較し、検証間に差し替えられたアーカイブを拒否する。既存ディレクトリを必須にし、WindowsはそのルートDACL、POSIXはrwxモードを一時ルートへ適用し、そのルート自体を公開する。独立レビューで指摘された非継承ACE消失を避けるための方式変更で、Windows CIに保護DACLとテスト専用SIDのルート限定ACE比較を追加した。run 46450785748は今回のステージルート公開修正・DACL追加前のコードで成功しており、更新後のWindows実行は未確認。ファイルシステム割当単位と各エントリの最低領域・1 MiB予備を含む容量見積もり、同階層`.sbxbak-*`へのno-replace rename、差し替え失敗時のロールバック試行を実装した。`memory/`とプロセス起動は対象外。プロセス停止・Hiveアンロードのフラグは呼び出し側の申告で、実状態を検出しない。ファイル単位ACL、ADS、ハードリンク、タイムスタンプ、属性は保存せず、Sandboxieの設定／FileRootPath・サービス・SandManには未接続。Linux Release buildとCTestは成功。Windows実機、失敗注入、並行改変への耐性は未確認で、製品機能ではなく試験フォルダー専用のプロトタイプとして扱う。
- SandManの既存API・UI・レジストリハイブ経路については `docs/ANALYSIS.md` を参照。

## 未実装・未検証

- SandManの右クリックメニュー、ターゲット選択、プロセス追跡、名前付きパイプAgent、box内起動、進捗ダイアログとの接続は未実装。
- ASLRスパイク計測プログラムは追加したが、Windows実機のx64／x86それぞれ20回の測定は未実施。記録対象は主要9アドレスと各起動時点のロード済み全モジュール名・ベースアドレスであり、全スレッド・モジュールパス等の保存やメモリ復元の成立を証明しない。
- `restore-tier-a`は既存ディレクトリに対する差し替えプロトタイプだが、Sandboxieサービスにプロセス終了を命じたり、RegHiveのアンロードを待ったり、設定からFileRootPathを解決したりはしない。確認フラグは呼び出し側の申告にすぎず、実ボックスに対するFreeze/Restore操作として扱ってはならない。
- `.sbxbase` 形式のアーカイブ作成はできるが、ベースラインの世代管理・直前バックアップ・危険操作確認・Reset/Registry Onlyは未実装。
- Windows x64/x86 CI [run 46450785748](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46450785748)ではTier A旧版までのBuild・CTest・Probe・CLI smoke testが成功した。現在の未コミット修正（ステージルート自体の公開と保護DACL・非継承ACE比較）はまだWindows実行されていない。いずれのCIもWindows実機での手動実行、Win32/WoW64、Sandboxie内の権限・ファイルロック・Hiveアンロード、既存SandManとのエンドツーエンド動作を確認するものではない。
- アーカイブはファイル単位ACL、NTFS代替データストリーム、ハードリンク、タイムスタンプ、属性を保存しない。Tier Aでは置換前ルートのDACL（Windows）またはrwxモード（POSIX）をステージルートへ適用し、そのルートを公開する。レジストリhiveの論理的一貫性も保証しない。packはファイルシステムsnapshotではないため、入力は停止・アンロード済みで、処理中も他プロセスが変更しないテストコピーに限ること。
- メモリ取得のWindows CIはコードレベル回帰を確認するもので、実機・Sandboxie実ボックス検証ではない。現在はコミット済み`MEM_PRIVATE`、書き込み可能な`MEM_IMAGE`、コミット済み`MEM_MAPPED`の内容、完全に読めたゼロページ、同じビット数の通常`CONTEXT_ALL`、ロード済みモジュール一覧、ベストエフォートの`handles.json`を保存する。型・名前・File位置の既知ハンドル試験とタイムアウト修正を含むWindows x86/x64 CI [run 46447049512](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46447049512)は成功した。XSTATE/AVXとWoW64ネイティブ側コンテキストは含まれず、mapped共有性も維持しない。ハンドル復元、ブートID・環境ブロック、配置照合、メモリ／スレッド復元は未実装。ディスクのTier Aは未統合のプロトタイプで、x64 Windows上の32-bit AgentによるWoW64取得は安全のため拒否する。G1〜G4は未実施で、取得データは復元に使えず、Sandboxie実ボックスで有効化しない。

## 安全ゲート

1. Tier Aの上書き相当操作は試験フォルダーだけを対象とし、実行前に旧ディレクトリを同階層`.sbxbak-*`へ移動する。バックアップ世代の自動削除はしない。
2. `ExtractArchive`の出力先は存在しないパスに限定し、既存先は拒否する。
3. 実ボックス復元の前提として、独立した停止・Hiveアンロード検出、Sandboxie設定からのFileRootPath照合、失敗注入とロールバック検証、直前バックアップ世代管理、SandMan連携、Windows実機テストが必要。Tier Aの確認フラグは安全証明ではない。
4. ドライバおよび`Sandboxie/core/drv`、`SbieDll.dll`は変更していない。
