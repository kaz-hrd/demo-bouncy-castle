package com.example.demo.bc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mockStatic;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.NativeServices;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;

class AesGcmFileCipherTests {

    private static final byte[] KEY = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f");
    private static final byte[] IV = HexFormat.of().parseHex("000102030405060708090a0b");
    private static final String[] PROVIDERS = { "SunJCE", "BC" };

    @TempDir
    Path dir;

    @Test
    void printNativeServicesInformation() {
        NativeServices services = CryptoServicesRegistrar.getNativeServices();
        System.out.println("Native services: " + services);
        System.out.println("Native status: " + services.getStatusMessage());
        System.out.println("Native supported: " + services.isSupported());
        System.out.println("Native installed: " + services.isInstalled());
        System.out.println("Native enabled: " + services.isEnabled());
        System.out.println("Native build date: " + services.getBuildDate());
        System.out.println("Native variant: " + services.getVariant());
        System.out.println("Native features: " + services.getFeatureSet());
        System.out.println("Native AES/GCM enabled: "
                + CryptoServicesRegistrar.hasEnabledService(NativeServices.AES_GCM));
    }

    static Stream<Arguments> plaintextSizesAndKeyLengths() {
        int[] sizes = { 0, 1, 15, 16, 17, 31, 32, 33, 8191, 8192, 8193, 20000 };
        return IntStream.of(16, 24, 32)
                .boxed()
                .flatMap(keyLength -> IntStream.of(sizes).mapToObj(size -> Arguments.of(size, keyLength)));
    }

    @ParameterizedTest(name = "plaintext={0} bytes, key={1} bytes")
    @MethodSource("plaintextSizesAndKeyLengths")
    void providersProduceCompatibleFiles(int size, int keyLength) throws Exception {
        byte[] data = new byte[size];
        byte[] key = new byte[keyLength];
        new Random(1234L + size).nextBytes(data);
        new Random(5678L + keyLength).nextBytes(key);
        Path input = dir.resolve("input");
        Files.write(input, data);
        byte[] previous = null;
        for (String encryptProvider : PROVIDERS) {
            Path encrypted = dir.resolve(encryptProvider + ".bin");
            AesGcmFileCipher.process(true, encryptProvider, key, input, encrypted);
            byte[] file = Files.readAllBytes(encrypted);
            assertEquals(12 + size + 16, file.length, encryptProvider);
            assertArrayEquals(IV, Arrays.copyOf(file, IV.length), encryptProvider);
            if (previous != null) {
                assertArrayEquals(previous, file, "encrypted data and tag differ between providers");
            }
            previous = file;
            for (String decryptProvider : PROVIDERS) {
                Path output = dir.resolve("output");
                AesGcmFileCipher.process(false, decryptProvider, key, encrypted, output);
                assertArrayEquals(data, Files.readAllBytes(output), encryptProvider + " -> " + decryptProvider);
            }
        }
    }

    @ParameterizedTest(name = "decrypt stream: plaintext={0} bytes")
    @ValueSource(ints = { 0, 1, 15, 16, 17, 8191, 8192, 8193, 20000 })
    void decryptReturnsOriginalPlaintextForBothProviders(int size) throws Exception {
        byte[] plaintext = new byte[size];
        new Random(1234L + size).nextBytes(plaintext);
        Path input = dir.resolve("plaintext");
        Path encrypted = dir.resolve("encrypted");
        Files.write(input, plaintext);
        for (String encryptProvider : PROVIDERS) {
            AesGcmFileCipher.process(true, encryptProvider, KEY, input, encrypted);
            for (String decryptProvider : PROVIDERS) {
                try (InputStream decrypted = AesGcmFileCipher.decrypt(decryptProvider, KEY, encrypted)) {
                    assertArrayEquals(plaintext, decrypted.readAllBytes(), encryptProvider + " -> " + decryptProvider);
                }
            }
        }
    }

    @Test
    void decryptRejectsInvalidInputAndAuthenticationFailures() throws Exception {
        Path input = dir.resolve("plaintext");
        Path encrypted = dir.resolve("encrypted");
        Files.write(input, new byte[32]);
        AesGcmFileCipher.process(true, "SunJCE", KEY, input, encrypted);
        byte[] valid = Files.readAllBytes(encrypted);
        byte[] wrongKey = KEY.clone();
        wrongKey[0] ^= 1;
        for (String provider : PROVIDERS) {
            Files.write(encrypted, new byte[IV.length - 1]);
            assertThrows(IllegalArgumentException.class, () -> AesGcmFileCipher.decrypt(provider, KEY, encrypted));
            for (String corruption : new String[] { "iv", "ciphertext", "tag", "truncated", "wrong key" }) {
                byte[] modified = valid.clone();
                switch (corruption) {
                    case "iv" -> modified[0] ^= 1;
                    case "ciphertext" -> modified[IV.length] ^= 1;
                    case "tag" -> modified[modified.length - 1] ^= 1;
                    case "truncated" -> modified = Arrays.copyOf(modified, IV.length);
                    case "wrong key" -> { }
                    default -> throw new IllegalStateException(corruption);
                }
                Files.write(encrypted, modified);
                byte[] key = corruption.equals("wrong key") ? wrongKey : KEY;
                String description = provider + ": " + corruption;
                if (provider.equals("BC")) {
                    assertThrows(GeneralSecurityException.class,
                            () -> AesGcmFileCipher.decrypt(provider, key, encrypted), description);
                }
                else {
                    try (InputStream decrypted = AesGcmFileCipher.decrypt(provider, key, encrypted)) {
                        assertThrows(IOException.class, decrypted::readAllBytes, description);
                    }
                }
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void bcDecryptDeletesIntermediateFileWhenStreamIsClosed(boolean readFully) throws Exception {
        Path input = dir.resolve("plaintext");
        Path encrypted = dir.resolve("encrypted");
        Path intermediate = dir.resolve("intermediate");
        byte[] plaintext = new byte[20000];
        new Random(1234).nextBytes(plaintext);
        Files.write(input, plaintext);
        AesGcmFileCipher.process(true, "SunJCE", KEY, input, encrypted);

        try (MockedStatic<Files> files = useIntermediateFile(intermediate)) {
            try (InputStream decrypted = AesGcmFileCipher.decrypt("BC", KEY, encrypted)) {
                assertTrue(Files.exists(intermediate));
                if (readFully) {
                    assertArrayEquals(plaintext, decrypted.readAllBytes());
                }
                else {
                    assertEquals(Byte.toUnsignedInt(plaintext[0]), decrypted.read());
                }
                assertTrue(Files.exists(intermediate));
            }
            assertFalse(Files.exists(intermediate));
        }
    }

    @Test
    void bcDecryptDeletesIntermediateFileWhenAuthenticationFails() throws Exception {
        Path input = dir.resolve("plaintext");
        Path encrypted = dir.resolve("encrypted");
        Path intermediate = dir.resolve("intermediate");
        byte[] plaintext = new byte[20000];
        new Random(1234).nextBytes(plaintext);
        Files.write(input, plaintext);
        AesGcmFileCipher.process(true, "SunJCE", KEY, input, encrypted);
        byte[] ciphertext = Files.readAllBytes(encrypted);
        ciphertext[ciphertext.length - 1] ^= 1;
        Files.write(encrypted, ciphertext);

        try (MockedStatic<Files> files = useIntermediateFile(intermediate)) {
            assertThrows(GeneralSecurityException.class, () -> AesGcmFileCipher.decrypt("BC", KEY, encrypted));
            files.verify(() -> Files.createTempFile("aes-gcm-", ".tmp"));
            assertFalse(Files.exists(intermediate));
        }
    }

    private MockedStatic<Files> useIntermediateFile(Path intermediate) {
        return mockStatic(Files.class, invocation -> {
            if (invocation.getMethod().getName().equals("createTempFile")
                    && Arrays.equals(invocation.getArguments(), new Object[] { "aes-gcm-", ".tmp" })) {
                return Files.createFile(intermediate);
            }
            return invocation.callRealMethod();
        });
    }

    @Test
    void decryptsKnownAesGcmVectors() throws Exception {
        byte[] key = new byte[16];
        String[][] vectors = {
                { "", "58e2fccefa7e3061367f1d57a4e7455a" },
                { "00000000000000000000000000000000",
                        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf" }
        };
        for (String[] vector : vectors) {
            Path input = dir.resolve("known-vector");
            try (var out = Files.newOutputStream(input)) {
                out.write(new byte[12]);
                out.write(HexFormat.of().parseHex(vector[1]));
            }
            for (String provider : PROVIDERS) {
                Path output = dir.resolve("known-vector-output");
                AesGcmFileCipher.process(false, provider, key, input, output);
                assertArrayEquals(HexFormat.of().parseHex(vector[0]), Files.readAllBytes(output), provider);
            }
        }
    }

    @Test
    void decryptionReadsIvFromInput() throws Exception {
        byte[] iv = HexFormat.of().parseHex("f0f1f2f3f4f5f6f7f8f9fafb");
        byte[] plaintext = "different IV".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"), new GCMParameterSpec(128, iv));
        byte[] ciphertext = cipher.doFinal(plaintext);
        Path input = dir.resolve("external.bin");
        try (var out = Files.newOutputStream(input)) {
            out.write(iv);
            out.write(ciphertext);
        }
        for (String provider : PROVIDERS) {
            Path output = dir.resolve("output");
            AesGcmFileCipher.process(false, provider, KEY, input, output);
            assertArrayEquals(plaintext, Files.readAllBytes(output));
        }
    }

    @Test
    void authenticationFailuresDoNotReplaceOutput() throws Exception {
        Path input = dir.resolve("input");
        Path encrypted = dir.resolve("encrypted");
        Path output = dir.resolve("output");
        byte[] plaintext = new byte[20000];
        new Random(1234).nextBytes(plaintext);
        Files.write(input, plaintext);
        byte[] original = { 1, 2, 3 };
        byte[] wrongKey = KEY.clone();
        wrongKey[0] ^= 1;
        for (String encryptProvider : PROVIDERS) {
            AesGcmFileCipher.process(true, encryptProvider, KEY, input, encrypted);
            byte[] file = Files.readAllBytes(encrypted);
            for (String decryptProvider : PROVIDERS) {
                for (String corruption : new String[] { "iv", "ciphertext", "tag", "truncated", "wrong key" }) {
                    byte[] modified = file.clone();
                    switch (corruption) {
                        case "iv" -> modified[0] ^= 1;
                        case "ciphertext" -> modified[IV.length] ^= 1;
                        case "tag" -> modified[modified.length - 1] ^= 1;
                        case "truncated" -> modified = Arrays.copyOf(modified, modified.length - 1);
                        case "wrong key" -> { }
                        default -> throw new IllegalStateException(corruption);
                    }
                    Files.write(encrypted, modified);
                    Files.write(output, original);
                    String description = encryptProvider + " -> " + decryptProvider + ": " + corruption;
                    assertThrows(GeneralSecurityException.class,
                            () -> AesGcmFileCipher.process(false, decryptProvider,
                                    corruption.equals("wrong key") ? wrongKey : KEY, encrypted, output),
                            description);
                    assertArrayEquals(original, Files.readAllBytes(output), description);
                    try (Stream<Path> paths = Files.list(dir)) {
                        assertTrue(paths.noneMatch(path -> path.getFileName().toString().startsWith(".aes-gcm-")),
                                description + ": temporary file remains");
                    }
                }
            }
        }
        Files.write(encrypted, new byte[12]);
        for (String decryptProvider : PROVIDERS) {
            assertThrows(GeneralSecurityException.class,
                    () -> AesGcmFileCipher.process(false, decryptProvider, KEY, encrypted, output));
            assertArrayEquals(original, Files.readAllBytes(output));
        }
    }

    @Test
    void commandLineArgumentsEncryptAndDecrypt() throws Exception {
        Path input = dir.resolve("input");
        Path encrypted = dir.resolve("encrypted");
        Path output = dir.resolve("output");
        byte[] data = { 1, 2, 3 };
        Files.write(input, data);
        String key = HexFormat.of().formatHex(KEY);
        DemoBouncyCastleApplication.run(
                new String[] { "encrypt", "SunJCE", input.toString(), encrypted.toString() }, key);
        DemoBouncyCastleApplication.run(
                new String[] { "decrypt", "BC", encrypted.toString(), output.toString() }, key);
        assertArrayEquals(data, Files.readAllBytes(output));
        DemoBouncyCastleApplication.run(
                new String[] { "encrypt", "BC", input.toString(), encrypted.toString() }, null);
        DemoBouncyCastleApplication.run(
                new String[] { "decrypt", "SunJCE", encrypted.toString(), output.toString() }, key);
        assertArrayEquals(data, Files.readAllBytes(output));
    }

    @Test
    @ResourceLock(Resources.SYSTEM_OUT)
    void nativeInformationIsPrintedOnlyForBc() throws Exception {
        Path input = dir.resolve("input");
        Path encrypted = dir.resolve("encrypted");
        Path output = dir.resolve("output");
        Files.write(input, new byte[] { 1, 2, 3 });
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try (PrintStream printStream = new PrintStream(captured, true, StandardCharsets.UTF_8)) {
            System.setOut(printStream);
            AesGcmFileCipher.process(true, "SunJCE", KEY, input, encrypted);
            assertEquals("", captured.toString(StandardCharsets.UTF_8));

            NativeServices services = CryptoServicesRegistrar.getNativeServices();
            for (boolean encrypt : new boolean[] { true, false }) {
                captured.reset();
                AesGcmFileCipher.process(encrypt, "BC", KEY, encrypt ? input : encrypted, output);
                String printed = captured.toString(StandardCharsets.UTF_8);
                assertEquals("Native status: " + services.getStatusMessage()
                        + ", Native supported: " + services.isSupported()
                        + ", Native installed: " + services.isInstalled()
                        + ", Native enabled: " + services.isEnabled()
                        + ", Native build date: " + services.getBuildDate()
                        + ", Native variant: " + services.getVariant()
                        + ", Native features: " + services.getFeatureSet()
                        + ", Native AES/GCM enabled: "
                        + CryptoServicesRegistrar.hasEnabledService(NativeServices.AES_GCM)
                        + System.lineSeparator(), printed);
            }
        }
        finally {
            System.setOut(original);
        }
    }

    @Test
    void rejectsInvalidInputWithoutOverwritingFiles() throws Exception {
        Path input = dir.resolve("input");
        Path output = dir.resolve("output");
        Files.write(input, new byte[11]);
        Files.write(output, new byte[] { 42 });
        for (String provider : PROVIDERS) {
            assertThrows(IllegalArgumentException.class,
                    () -> AesGcmFileCipher.process(false, provider, KEY, input, output));
            assertArrayEquals(new byte[] { 42 }, Files.readAllBytes(output));
            assertThrows(IllegalArgumentException.class,
                    () -> AesGcmFileCipher.process(true, provider, KEY, input, input));
        }
        String[] args = { "encrypt", "SunJCE", input.toString(), output.toString() };
        assertThrows(IllegalArgumentException.class, () -> DemoBouncyCastleApplication.run(args, ""));
        assertThrows(IllegalArgumentException.class, () -> DemoBouncyCastleApplication.run(args, "xyz"));
        assertThrows(IllegalArgumentException.class, () -> DemoBouncyCastleApplication.run(args, "00"));
        assertThrows(IllegalArgumentException.class,
                () -> DemoBouncyCastleApplication.run(new String[] { "encrypt", "invalid", input.toString(),
                        output.toString() }, HexFormat.of().formatHex(KEY)));
    }
}
