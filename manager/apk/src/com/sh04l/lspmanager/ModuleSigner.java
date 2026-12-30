package com.sh04l.lspmanager;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

/**
 * On-device kernel module signer (PKCS#7 detached SignedData, format required
 * by kernel module_sig_check / verify_pkcs7_signature).
 *
 * Android 11's BoringSSL PKCS7_sign only implements the certificate-bundling
 * mode, not signing, so we build the DER structure directly and use JCA's
 * SHA256withRSA. No native library or private key on a PC is needed.
 *
 * Layout of the signed .ko:
 *   [module bytes][PKCS#7 SignedData DER][12-byte module_signature][magic]
 */
final class ModuleSigner {

    private static final byte[] OID_SIGNED_DATA = oid(new int[]{1, 2, 840, 113549, 1, 7, 2});
    private static final byte[] OID_DATA        = oid(new int[]{1, 2, 840, 113549, 1, 7, 1});
    private static final byte[] OID_SHA512      = oid(new int[]{2, 16, 840, 1, 101, 3, 4, 2, 3});
    private static final byte[] OID_RSA         = oid(new int[]{1, 2, 840, 113549, 1, 1, 1});
    private static final byte[] MAGIC = "~Module signature appended~\n".getBytes();

    private ModuleSigner() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 4) {
            System.err.println("usage: ModuleSigner <module> <dest> <key.pem> <cert.der>");
            System.exit(2);
        }
        sign(new File(args[0]), new File(args[1]), new File(args[2]), new File(args[3]));
        System.out.println("signed " + args[0] + " -> " + args[1]);
    }

    /** Signs {@code module} in place (or to {@code dest}) with PEM key + DER cert. */
    static void sign(File module, File dest, File pemKey, File derCert) throws Exception {
        byte[] data = readAll(module);
        byte[] pem = readAll(pemKey);
        String text = new String(pem, "US-ASCII");
        String b64 = text.replaceAll("-----[^-]+-----", "")
                .replaceAll("\\s+", "");
        PrivateKey key = KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(base64Decode(b64)));

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(new FileInputStream(derCert));

        Signature sig = Signature.getInstance("SHA512withRSA");
        sig.initSign(key);
        sig.update(data);
        byte[] signature = sig.sign();

        byte[] pkcs7 = buildPkcs7(cert, signature);

        ByteArrayOutputStream out = new ByteArrayOutputStream(data.length + pkcs7.length + 64);
        out.write(data);
        out.write(pkcs7);
        byte[] footer = new byte[12];
        footer[2] = 2; /* PKEY_ID_PKCS7 */
        int n = pkcs7.length;
        footer[8]  = (byte) ((n >>> 24) & 0xff); /* sig_len is big-endian */
        footer[9]  = (byte) ((n >>> 16) & 0xff);
        footer[10] = (byte) ((n >>> 8) & 0xff);
        footer[11] = (byte) (n & 0xff);
        out.write(footer);
        out.write(MAGIC);
        writeAll(dest, out.toByteArray());
    }

    private static byte[] buildPkcs7(X509Certificate cert, byte[] signature) throws Exception {
        /* Kernel 4.14's pkcs7_parser expects SHA-512 AlgorithmIdentifier with
         * no NULL parameter (matching scripts/sign-file.c output). */
        byte[] algSha512  = seq(OID_SHA512);
        byte[] algRsa     = seq(concat(OID_RSA, tlv(0x05, new byte[0])));
        byte[] issuer     = cert.getIssuerX500Principal().getEncoded();
        byte[] serial     = tlv(0x02, cert.getSerialNumber().toByteArray());
        byte[] sid        = seq(concat(issuer, serial));
        byte[] signerInfo = seq(concat(
                tlv(0x02, new byte[]{1}),
                sid,
                algSha512,
                algRsa,
                tlv(0x04, signature)));

        byte[] signedData = seq(concat(
                tlv(0x02, new byte[]{1}),
                set(algSha512),
                seq(OID_DATA),
                set(signerInfo)));

        return seq(concat(OID_SIGNED_DATA, tlv(0xa0, signedData)));
    }

    private static byte[] tlv(int tag, byte[] v) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        int len = v.length;
        if (len < 128) {
            o.write(len);
        } else {
            int bytes = 0;
            for (int t = len; t > 0; t >>>= 8) bytes++;
            o.write(0x80 | bytes);
            for (int i = bytes - 1; i >= 0; i--) o.write((len >>> (8 * i)) & 0xff);
        }
        o.write(v, 0, len);
        return o.toByteArray();
    }

    private static byte[] seq(byte[] v) { return tlv(0x30, v); }
    private static byte[] set(byte[] v) { return tlv(0x31, v); }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts) o.write(p, 0, p.length);
        return o.toByteArray();
    }

    private static byte[] oid(int[] values) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(40 * values[0] + values[1]);
        for (int i = 2; i < values.length; i++) {
            int v = values[i];
            ByteArrayOutputStream tmp = new ByteArrayOutputStream();
            tmp.write(v & 0x7f);
            v >>>= 7;
            while (v > 0) {
                tmp.write((v & 0x7f) | 0x80);
                v >>>= 7;
            }
            byte[] bytes = tmp.toByteArray();
            for (int j = bytes.length - 1; j >= 0; j--) o.write(bytes[j]);
        }
        return tlv(0x06, o.toByteArray());
    }

    private static byte[] base64Decode(String s) {
        final String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int acc = 0, bits = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '=') break;
            int idx = alphabet.indexOf(c);
            if (idx < 0) continue;
            acc = (acc << 6) | idx;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.write((acc >>> bits) & 0xff);
            }
        }
        return out.toByteArray();
    }

    private static byte[] readAll(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        byte[] buf = new byte[(int) f.length()];
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) break;
            off += n;
        }
        in.close();
        return Arrays.copyOf(buf, off);
    }

    private static void writeAll(File f, byte[] data) throws Exception {
        FileOutputStream out = new FileOutputStream(f);
        out.write(data);
        out.close();
    }
}
