package com.example.demo.bc;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.HexFormat;

import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class DemoBouncyCastleApplication {

    private static final String DEFAULT_KEY_HEX = "000102030405060708090a0b0c0d0e0f";

    public static void main(String[] args) {
        try {
            run(args, System.getenv("AES_KEY_HEX"));
        }
        catch (Exception ex) {
            System.err.println("Error: " + ex.getMessage());
            System.exit(1);
        }
    }

    static void run(String[] args, String keyHex) throws IOException, GeneralSecurityException {
        if (args.length != 4 || !(args[0].equals("encrypt") || args[0].equals("decrypt"))) {
            throw new IllegalArgumentException(
                    "Usage: <encrypt|decrypt> <SunJCE|BC> <input-file> <output-file>");
        }
        if (keyHex == null) {
            keyHex = DEFAULT_KEY_HEX;
        }
        byte[] key;
        try {
            key = HexFormat.of().parseHex(keyHex);
        }
        catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("AES_KEY_HEX must contain hexadecimal characters.", ex);
        }
        if (key.length != 16 && key.length != 24 && key.length != 32) {
            throw new IllegalArgumentException("AES_KEY_HEX must encode 16, 24, or 32 bytes.");
        }
        AesGcmFileCipher.process(args[0].equals("encrypt"), args[1], key, Path.of(args[2]), Path.of(args[3]));
    }
}
