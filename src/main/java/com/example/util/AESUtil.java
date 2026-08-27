package com.example.util;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

@Component
public class AESUtil {

    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    private static final int IV_LENGTH = 12;
    private static final int TAG_LENGTH = 128;

    @Value("${encryption.secret}")
    private String secretKey;

    // Encrypt
    public String encrypt(String plainText) throws Exception {

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);

        byte[] iv = new byte[IV_LENGTH];
        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(iv);

        SecretKeySpec keySpec = new SecretKeySpec(
                secretKey.getBytes(StandardCharsets.UTF_8),
                ALGORITHM);

        GCMParameterSpec gcmParameterSpec =
                new GCMParameterSpec(TAG_LENGTH, iv);

        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmParameterSpec);

        byte[] encryptedBytes =
                cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

        ByteBuffer byteBuffer =
                ByteBuffer.allocate(iv.length + encryptedBytes.length);

        byteBuffer.put(iv);
        byteBuffer.put(encryptedBytes);

        return Base64.getEncoder()
                .encodeToString(byteBuffer.array());
    }

    // Decrypt
    public String decrypt(String encryptedText) throws Exception {

        byte[] decodedBytes =
                Base64.getDecoder().decode(encryptedText);

        ByteBuffer byteBuffer = ByteBuffer.wrap(decodedBytes);

        byte[] iv = new byte[IV_LENGTH];
        byteBuffer.get(iv);

        byte[] cipherBytes =
                new byte[byteBuffer.remaining()];

        byteBuffer.get(cipherBytes);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);

        SecretKeySpec keySpec =
                new SecretKeySpec(
                        secretKey.getBytes(StandardCharsets.UTF_8),
                        ALGORITHM);

        GCMParameterSpec gcmParameterSpec =
                new GCMParameterSpec(TAG_LENGTH, iv);

        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmParameterSpec);

        byte[] decryptedBytes =
                cipher.doFinal(cipherBytes);

        return new String(decryptedBytes, StandardCharsets.UTF_8);
    }
}
