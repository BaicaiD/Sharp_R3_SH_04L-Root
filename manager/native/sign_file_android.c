/* sign_file_android — 设备端内核模块签名（链接 Android BoringSSL libcrypto.so）
 *
 * 用法: sign_file_android <hash_algo> <key.pem> <cert.der> <module> [<dest>]
 *   例: sign_file_android sha512 modsign.key modsign.der kernelsu.ko kernelsu.signed.ko
 *
 * 与内核 scripts/sign-file.c 的 PKCS#7 格式完全一致，仅手写 BoringSSL ABI 声明，
 * 避免 NDK 交叉编译时引入 x86 glibc/OpenSSL 头文件冲突。
 * 依赖系统 /apex/com.android.conscrypt/lib64/libcrypto.so（提供 PKCS7_sign）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

typedef struct bio_st BIO;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct x509_st X509;
typedef struct pkcs7_st PKCS7;

extern BIO *BIO_new_file(const char *filename, const char *mode);
extern int BIO_read(BIO *b, void *data, int len);
extern int BIO_write(BIO *b, const void *data, int len);
extern long BIO_number_written(BIO *b);
extern int BIO_reset(BIO *b);
extern int BIO_free(BIO *a);
extern EVP_PKEY *PEM_read_bio_PrivateKey(BIO *bp, EVP_PKEY **x, void *cb, void *u);
extern X509 *PEM_read_bio_X509(BIO *bp, X509 **x, void *cb, void *u);
extern X509 *d2i_X509(X509 **xp, const unsigned char **pp, long length);
extern PKCS7 *PKCS7_sign(X509 *signcert, EVP_PKEY *pkey, void *certs, BIO *data, int flags);
extern int i2d_PKCS7_bio(BIO *bp, const PKCS7 *p7);
extern unsigned long ERR_get_error(void);
extern void ERR_error_string_n(unsigned long e, char *buf, size_t len);

/* BoringSSL pkcs7.h flags (note: PKCS7_BINARY is 0x80, not OpenSSL's 0x20) */
#define PKCS7_NOCERTS   0x2
#define PKCS7_DETACHED  0x40
#define PKCS7_BINARY    0x80
#define PKCS7_NOATTR    0x100
#define PKEY_ID_PKCS7   2

struct module_signature {
    uint8_t algo;        /* PKEY_ALGO (0 = unspecified) */
    uint8_t hash;        /* HASH_ALGO (0 = unspecified) */
    uint8_t id_type;     /* PKEY_ID_PKCS7 */
    uint8_t signer_len;
    uint8_t key_id_len;
    uint8_t __pad[3];
    uint32_t sig_len;    /* network byte order */
};

static char magic_number[] = "~Module signature appended~\n";

static void die(const char *what) {
    fprintf(stderr, "sign_file_android: %s failed\n", what);
    exit(1);
}

static X509 *read_cert(const char *path) {
    BIO *b = BIO_new_file(path, "rb");
    if (!b) die("BIO_new_file cert");
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    if (x) return x;

    FILE *f = fopen(path, "rb");
    if (!f) die("open cert");
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *buf = malloc(sz);
    if (!buf || fread(buf, 1, sz, f) != (size_t)sz) die("read cert");
    fclose(f);
    const unsigned char *p = buf;
    x = d2i_X509(NULL, &p, sz);
    free(buf);
    if (!x) die("parse cert (PEM/DER)");
    return x;
}

int main(int argc, char **argv) {
    if (argc < 5 || argc > 6) {
        fprintf(stderr, "usage: %s <hash> <key.pem> <cert.der> <module> [<dest>]\n", argv[0]);
        return 2;
    }
    const char *hash_algo = argv[1];
    const char *key_name = argv[2];
    const char *cert_name = argv[3];
    const char *module_name = argv[4];
    const char *dest_name = argc == 6 ? argv[5] : module_name;
    (void)hash_algo;  /* PKCS7_sign picks the digest from the key/cert */

    BIO *bk = BIO_new_file(key_name, "rb");
    if (!bk) die("BIO_new_file key");
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bk, NULL, NULL, NULL);
    BIO_free(bk);
    if (!key) die("PEM_read_bio_PrivateKey");

    X509 *cert = read_cert(cert_name);

    BIO *bm = BIO_new_file(module_name, "rb");
    if (!bm) die("BIO_new_file module");

    /* Android 11's BoringSSL PKCS7_sign accepts a narrower flag set than
     * modern BoringSSL; probe combinations until one succeeds. */
    static const int flag_sets[] = {
        PKCS7_NOATTR | PKCS7_BINARY | PKCS7_NOCERTS | PKCS7_DETACHED,
        PKCS7_NOCERTS | PKCS7_BINARY | PKCS7_DETACHED,
        PKCS7_NOATTR | PKCS7_NOCERTS | PKCS7_DETACHED,
        PKCS7_NOCERTS | PKCS7_DETACHED,
        PKCS7_BINARY | PKCS7_DETACHED,
        PKCS7_DETACHED,
    };
    PKCS7 *pkcs7 = NULL;
    int used_flags = 0;
    for (size_t i = 0; i < sizeof(flag_sets) / sizeof(flag_sets[0]); i++) {
        BIO_reset(bm);
        pkcs7 = PKCS7_sign(cert, key, NULL, bm, flag_sets[i]);
        if (pkcs7) { used_flags = flag_sets[i]; break; }
        unsigned long e = ERR_get_error();
        char errbuf[128] = {0};
        ERR_error_string_n(e, errbuf, sizeof(errbuf));
        fprintf(stderr, "PKCS7_sign flags=%#x failed: %s\n", flag_sets[i], errbuf);
    }
    if (!pkcs7) die("PKCS7_sign (all flag sets)");
    fprintf(stderr, "PKCS7_sign ok flags=%#x\n", used_flags);

    BIO *bd = BIO_new_file(dest_name, "wb");
    if (!bd) die("BIO_new_file dest");
    if (BIO_reset(bm) != 0) die("BIO_reset module");
    char buf[4096];
    int n;
    while ((n = BIO_read(bm, buf, sizeof(buf))) > 0) {
        if (BIO_write(bd, buf, n) < 0) die("BIO_write module");
    }
    long module_size = BIO_number_written(bd);

    if (i2d_PKCS7_bio(bd, pkcs7) < 0) die("i2d_PKCS7_bio");
    long sig_size = BIO_number_written(bd) - module_size;

    struct module_signature sig_info;
    memset(&sig_info, 0, sizeof(sig_info));
    sig_info.id_type = PKEY_ID_PKCS7;
    sig_info.sig_len = htonl((uint32_t)sig_size);
    if (BIO_write(bd, &sig_info, sizeof(sig_info)) < 0) die("BIO_write sig_info");
    if (BIO_write(bd, magic_number, sizeof(magic_number) - 1) < 0) die("BIO_write magic");
    if (BIO_free(bd) < 0) die("BIO_free dest");

    BIO_free(bm);
    printf("signed %s -> %s (module=%ld sig=%ld)\n", module_name, dest_name, module_size, sig_size);
    return 0;
}
