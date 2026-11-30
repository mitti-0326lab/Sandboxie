# 実装判断と未解決事項

## 採用した作業基準

- ローカル作業ブランチ: `custom/sbxstate`
- 上流: `sandboxie-plus/Sandboxie` の `master`、HEAD `e68df2f9564c396c749dbaf122b6fb3735a439c1`（2026-11-27）
- 公式リリースページで確認できる最新リリース表示は v1.19.1 / 5.74.1 だが、ユーザーが実際に使っているSandboxie-Plusの版は未確認。実機版との互換性を保証するものではない。
- 最初に試した `v5.40.1` タグは2020年のSandboxie Classicコードで、SandManを含まないため破棄し、現行masterを作業基準に変更した。
- GitHub専用連携CLIはアカウント `mitti-0326lab` として利用。公開フォーク [mitti-0326lab/Sandboxie](https://github.com/mitti-0326lab/Sandboxie) の `custom/sbxstate` にpush済み。最新のWindows x64/x86 Configure・Build・CTest・Probe自己試験・CLI smoke test成功run: [46440305620](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46440305620)。このrunではコミット済み`MEM_PRIVATE`、書き込み可能`MEM_IMAGE`、コミット済みページファイル-backed`MEM_MAPPED`の既知マーカー取得と`.sbxstate`往復、mapped共有関係が保持されない警告を検査した。PE配置メタデータの詳細検証は[run 46438612850](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46438612850)でx86/x64双方成功。ASLR JSON v2の通常版／`/DYNAMICBASE:NO`版で全サンプルの全ロード済みモジュール一覧を検査するCTestは[run 46436169680](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46436169680)でx64/x86双方成功した。Probeは子終了と作業ディレクトリ削除の成功をCIで確認し、削除失敗はJSON/stderrと終了コードに反映する。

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
- 2026-11-30にWindows用の限定的メモリ取得試作を段階拡張。指定した同一ユーザー／同一セッションのプロセスを一時停止し、合計最大2 GiB・領域メタデータ1万件・100万走査領域までを上限として、コミット済み`MEM_PRIVATE`、書き込み可能なコミット済み`MEM_IMAGE`、コミット済み`MEM_MAPPED`のバイト内容を取得して`regions.json`と領域バイナリを新規所有者保護ディレクトリへ公開する。予約`MEM_PRIVATE`と読み取り専用`MEM_IMAGE`は分類・属性のみ記録し、`MEM_IMAGE`はロード済みモジュールパス・PEタイムスタンプ・SizeOfImageも記録する。`MEM_MAPPED`の内容は保存するが共有性は保持せず、共有セクションやファイル／名前付きセクションの再オープン性を保証しない制限をメタデータとCLI警告に残す。読めなかった領域のオフセットを記録し、x64 Windows上で32-bit AgentからWoW64対象を取得する場合は64-bit PEB/TEBを安全に除外できないためfail-closedで拒否する。アーカイブAPIとCLIは取得データを`.sbxstate`の`memory/`へ格納できる。Windows CI [run 46440305620](https://github.com/mitti-0326lab/Sandboxie/actions/runs/46440305620)ではx86/x64双方でprivate/image/mapped各既知マーカーの保存・`.sbxstate`往復、mapped共有警告、Probe・CLI smoke testを確認する。Linux Release/CTestと合成データのCLI smoke testも通過。スレッドCPU文脈、独立した完全なmodules.json、ハンドル、配置照合、復元は含まず、`restore_ready:false`。
- SandManの既存API・UI・レジストリハイブ経路については `docs/ANALYSIS.md` を参照。

## 未実装・未検証

- SandManの右クリックメニュー、ターゲット選択、プロセス追跡、名前付きパイプAgent、box内起動、進捗ダイアログとの接続は未実装。
- ASLRスパイク計測プログラムは追加したが、Windows実機のx64／x86それぞれ20回の測定は未実施。記録対象は主要9アドレスと各起動時点のロード済み全モジュール名・ベースアドレスであり、全スレッド・モジュールパス等の保存やメモリ復元の成立を証明しない。
- CLIは任意ディレクトリをアーカイブして検証・展開するだけで、Sandboxieサービスに対してプロセス終了を命じたり、RegHiveのアンロードを待ったり、実際のFileRootPathへ差し戻したりはしない。実ボックスに対するFreeze/Restore操作として扱ってはならない。
- `.sbxbase` 形式のアーカイブ作成はできるが、ベースラインの世代管理・直前バックアップ・危険操作確認・Reset/Registry Onlyは未実装。
- GitHub-hosted Windows x64/x86でのビルド、単体テスト、CLIのpack/verify/extract実行は成功済み。ただし、Windows実機での手動実行、Win32/WoW64、Sandboxie内の権限・ファイルロック・Hiveアンロード、既存SandManとのエンドツーエンド動作は未確認。CI成功は実ボックスFreeze/Restoreの検証を意味しない。
- ACL、NTFS代替データストリーム、ハードリンク、タイムスタンプ、ファイル属性、レジストリhiveの論理的一貫性は今回のアーカイブAPIでは保証しない。packはファイルシステムsnapshotではないため、入力は停止・アンロード済みで、処理中も他プロセスが変更しないテストコピーに限ること。
- メモリの限定的取得だけを試作した。メモリ取得のWindows CIはコードレベル回帰を確認するもので、実機・Sandboxie実ボックス検証ではない。x64 Windows上の32-bit AgentによるWoW64取得は安全のため拒否する。現在はコミット済み`MEM_PRIVATE`、書き込み可能な`MEM_IMAGE`、コミット済み`MEM_MAPPED`の内容を保存し、予約`MEM_PRIVATE`と読み取り専用`MEM_IMAGE`は分類・属性を記録する。`MEM_IMAGE`はパス・PEタイムスタンプ・SizeOfImageも記録する。mapped領域は共有性を維持せず、ファイル／名前付きセクションの再オープンも保証しない。ゼロページのスパース化、スレッドCPU文脈・独立した完全なモジュール一覧・ハンドルの保存、配置照合、メモリ／スレッド／ハンドル復元は未実装。G1〜G4は未実施。取得データは復元に使えず、Sandboxie実ボックスで有効化しない。

## 安全ゲート

1. 現行ファイルを自動削除・上書きするAPIは提供しない。
2. `ExtractArchive`の出力先は存在しないパスに限定し、既存先は拒否する。
3. 実ボックスの復元には、今後、停止状態確認、RegHiveアンロード確認、`.sbxbak`作成、FileRootPath配下検証、失敗時ロールバックの実装とWindows実機テストが必要。
4. ドライバおよび`Sandboxie/core/drv`、`SbieDll.dll`は変更していない。
