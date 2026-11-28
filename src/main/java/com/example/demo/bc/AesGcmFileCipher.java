package com.example.demo.bc;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.util.HexFormat;

import javax.crypto.Cipher;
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
			case "SunJCE" -> Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
			case "BC" -> {
				Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", new BouncyCastleProvider());
				NativeServices nativeServices = CryptoServicesRegistrar.getNativeServices();
				System.out.println("Native status: " + nativeServices.getStatusMessage());
				System.out.println("Native supported: " + nativeServices.isSupported());
				System.out.println("Native installed: " + nativeServices.isInstalled());
				System.out.println("Native enabled: " + nativeServices.isEnabled());
				System.out.println("Native build date: " + nativeServices.getBuildDate());
				System.out.println("Native variant: " + nativeServices.getVariant());
				System.out.println("Native features: " + nativeServices.getFeatureSet());
				System.out.println("Native AES/GCM enabled: "
						+ CryptoServicesRegistrar.hasEnabledService(NativeServices.AES_GCM));
				yield cipher;
			}
			default -> throw new IllegalArgumentException("Provider must be SunJCE or BC.");
		};
	}
}
