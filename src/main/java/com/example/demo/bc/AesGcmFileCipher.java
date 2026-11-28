package com.example.demo.bc;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.util.HexFormat;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.NativeServices;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

final class AesGcmFileCipher {

    private static final byte[] IV = HexFormat.of().parseHex("000102030405060708090a0b");
    private static final int TAG_BITS = 128;

    private AesGcmFileCipher() {
    }

    /**
     * Decrypts the input file using AES-GCM with the specified provider and key.
     * 
     * @param provider the cryptographic provider ("SunJCE" or "BC")
     * @param key the AES key
     * @param input the path to the input file
     * @return an InputStream of the decrypted content
     * @throws IOException if an I/O error occurs
     * @throws GeneralSecurityException if a cryptographic error occurs
     */
    public static InputStream decrypt(String provider, byte[] key, Path input) throws IOException, GeneralSecurityException {
        Cipher cipher = createCipher(provider);
        InputStream in = Files.newInputStream(input);
        byte[] iv = in.readNBytes(IV.length);
        if (iv.length != IV.length) {
            throw new IllegalArgumentException("Input file is too short to contain an IV.");
        }
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));
        if("SunJCE".equals(provider)) {
            return new CipherInputStream(in, cipher);
        }else{
            // BCの場合は、いったん、InputStreamから8Kibづつ読み込んで、一時ファイルに復号結果に書き出し、
            // 認証タグの検証が正常完了したら、その一時ファイルのInputStreamを返却する
            try(in){
                Path temp = Files.createTempFile("aes-gcm-", ".tmp");
                try (OutputStream out = Files.newOutputStream(temp)) {
                    byte[] buffer = new byte[8192];
                    int length;
                    while ((length = in.read(buffer)) != -1) {
                        byte[] result = cipher.update(buffer, 0, length);
                        if (result != null) {
                            out.write(result);
                        }
                    }
                    out.write(cipher.doFinal());
                } catch(Exception e) {
                    // 復号に失敗した場合は一時ファイルを削除して例外を再スロー
                    Files.deleteIfExists(temp);
                    throw e;
                }
                // InputStreamをcloseするタイミングで、一時ファイルも削除されるようにする
                return new FilterInputStream(Files.newInputStream(temp)) {
                    @Override
                    public void close() throws IOException {
                        super.close();
                        Files.deleteIfExists(temp);
                    }
                };
            }
        }
    }

    static void process(boolean encrypt, String provider, byte[] key, Path input, Path output)
            throws IOException, GeneralSecurityException {
        Cipher cipher = createCipher(provider);
        Path destination = output.toAbsolutePath().normalize();
        if (input.toAbsolutePath().normalize().equals(destination)
                || (Files.exists(destination) && Files.isSameFile(input, destination))) {
            throw new IllegalArgumentException("Input and output files must be different.");
        }

        try (InputStream in = Files.newInputStream(input)) {
            byte[] iv = encrypt ? IV : in.readNBytes(IV.length);
            if (iv.length != IV.length) {
                throw new IllegalArgumentException("Input file is too short to contain an IV.");
            }
            cipher.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));

            Path temp = Files.createTempFile(destination.getParent(), ".aes-gcm-", ".tmp");
            try {
                try (OutputStream out = Files.newOutputStream(temp)) {
                    if (encrypt) {
                        out.write(iv);
                    }
                    byte[] buffer = new byte[8192];
                    int length;
                    while ((length = in.read(buffer)) != -1) {
                        byte[] result = cipher.update(buffer, 0, length);
                        if (result != null) {
                            out.write(result);
                        }
                    }
                    out.write(cipher.doFinal());
                }
                Files.move(temp, destination, StandardCopyOption.REPLACE_EXISTING);
            }
            finally {
                Files.deleteIfExists(temp);
            }
        }
    }

    private static Cipher createCipher(String provider) throws GeneralSecurityException {
        return switch (provider) {
            case "SunJCE" -> Cipher.getInstance("AES/GCM/NoPadding");
            case "BC" -> {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", new BouncyCastleProvider());
                NativeServices nativeServices = CryptoServicesRegistrar.getNativeServices();
                StringBuilder info = new StringBuilder();
                info.append("Native status: ").append(nativeServices.getStatusMessage())
                        .append(", Native supported: ").append(nativeServices.isSupported())
                        .append(", Native installed: ").append(nativeServices.isInstalled())
                        .append(", Native enabled: ").append(nativeServices.isEnabled())
                        .append(", Native build date: ").append(nativeServices.getBuildDate())
                        .append(", Native variant: ").append(nativeServices.getVariant())
                        .append(", Native features: ").append(nativeServices.getFeatureSet())
                        .append(", Native AES/GCM enabled: ")
                        .append(CryptoServicesRegistrar.hasEnabledService(NativeServices.AES_GCM));
                System.out.println(info);
                yield cipher;
            }
            default -> throw new IllegalArgumentException("Provider must be SunJCE or BC.");
        };
    }
}
