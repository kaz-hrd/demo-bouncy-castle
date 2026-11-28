# AES/GCM ファイル暗号化の検証

SunJCE と Bouncy Castle LTS（BC）で AES/GCM の暗号化・復号を検証するコマンドラインアプリケーションです。Java 25 が必要です。

**検証専用:** 暗号化時の IV は固定値で、環境変数未指定時は公開された固定鍵を使用します。同じ鍵と IV を複数回使用すると GCM の機密性と完全性が損なわれます。本番用途には使用しないでください。

## ビルドと実行

```sh
./mvnw package

# 任意: 16、24、32 バイトの鍵をそれぞれ 32、48、64 桁の16進数で指定
export AES_KEY_HEX=000102030405060708090a0b0c0d0e0f

java -jar target/demo-bouncy-castle-0.0.1-SNAPSHOT.jar encrypt SunJCE input.txt encrypted.bin
java -jar target/demo-bouncy-castle-0.0.1-SNAPSHOT.jar decrypt BC encrypted.bin decrypted.txt
```

形式は `encrypt|decrypt SunJCE|BC 入力ファイル 出力ファイル` です。`AES_KEY_HEX` が未指定の場合は固定鍵 `000102030405060708090a0b0c0d0e0f` を使用します。空文字や不正な値はエラーです。復号には暗号化時と同じ鍵が必要ですが、プロバイダーは変更できます。入力と出力には異なるファイルを指定してください。成功時は出力先を置き換えます。認証失敗などのエラー時は終了コード 1 を返し、既存の出力先を変更しません。

`BC` を選択すると、ネイティブ機能の状態、実装の種類、利用可能な機能、AES/GCMの有効状態などを標準出力に1行で表示します。

Java 25 で BC のネイティブアクセスに関する警告が表示される場合は、`java --enable-native-access=ALL-UNNAMED -jar ...` のように指定できます。

## テスト

`./mvnw test` で SunJCE と BC の暗号化結果と相互復号を検証します。空データ、AESのブロック境界、読み込みバッファー境界、各鍵長、既知のテストベクトル、改ざん・鍵違いによる認証失敗を含みます。データサイズの上限は検証しません。

GitHubへのPush時にも、GitHub Actionsの `ubuntu-24.04-arm` ランナーとJava 25でテストを実行します。非公開リポジトリでは利用枠を超えると課金される場合があります。

## ファイル形式

`IV (12 バイト) || 暗号文 || GCM 認証タグ (16 バイト)`。追加認証データ（AAD）は使用しません。暗号化時の IV は `000102030405060708090a0b`、復号時は入力ファイルの先頭から IV を読み取ります。
