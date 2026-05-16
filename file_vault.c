#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define KEY_LEN 32 // AES-256
#define IV_LEN 12
#define SALT_LEN 16
#define TAG_LEN 16  
#define PBKDF2_ITERATIONS 200000
#define MAX_FIELD 512
#define MAX_INFO 4096
#define SECRET_FILE "secret.enc"

static void handle_errors(void)
{
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static void write_encrypted_file(FILE *fp, uint8_t value)
{
    if (fwrite(&value, 1, 1, fp) != 1) {
        perror("fwrite");
        exit(EXIT_FAILURE);
    }
}

static uint8_t read_encrypted_file(FILE *fp)
{
    uint8_t value;

    if (fread(&value, 1, 1, fp) != 1) {
        fprintf(stderr, "Could not read file length\n");
        exit(EXIT_FAILURE);
    }

    return value;
}

static void derive_key(const char *password,
                       const unsigned char salt[SALT_LEN],
                       unsigned char key[KEY_LEN])
{
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                          salt, SALT_LEN,
                          PBKDF2_ITERATIONS,
                          EVP_sha256(),
                          KEY_LEN, key) != 1) {
        handle_errors();
    }
}

static int encrypt_data(const unsigned char *plaintext, int plaintext_len,
                        const unsigned char key[KEY_LEN],
                        const unsigned char iv[IV_LEN],
                        unsigned char *ciphertext,
                        unsigned char tag[TAG_LEN])
{
    EVP_CIPHER_CTX *ctx;
    int len;
    int ciphertext_len;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        handle_errors();
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        handle_errors();
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) {
        handle_errors();
    }

    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        handle_errors();
    }

    if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len) != 1) {
        handle_errors();
    }
    ciphertext_len = len;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
        handle_errors();
    }
    ciphertext_len += len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1) {
        handle_errors();
    }

    EVP_CIPHER_CTX_free(ctx);
    return ciphertext_len;
}

static void save_encrypted_file(const char *path,
                                const unsigned char salt[SALT_LEN],
                                const unsigned char iv[IV_LEN],
                                const unsigned char tag[TAG_LEN],
                                const unsigned char *ciphertext,
                                uint32_t ciphertext_len)
{
    FILE *fp = fopen(path, "wb");

    if (fp == NULL) {
        perror(path);
        exit(EXIT_FAILURE);
    }

    if (
        fwrite(salt, 1, SALT_LEN, fp) != SALT_LEN ||
        fwrite(iv, 1, IV_LEN, fp) != IV_LEN ||
        fwrite(tag, 1, TAG_LEN, fp) != TAG_LEN) {
        perror("fwrite");
        fclose(fp);
        exit(EXIT_FAILURE);
    }

    write_encrypted_file(fp, ciphertext_len);

    if (fwrite(ciphertext, 1, ciphertext_len, fp) != ciphertext_len) {
        perror("fwrite");
        fclose(fp);
        exit(EXIT_FAILURE);
    }

    fclose(fp);
}

static unsigned char *load_encrypted_file(const char *path,
                                          unsigned char salt[SALT_LEN],
                                          unsigned char iv[IV_LEN],
                                          unsigned char tag[TAG_LEN],
                                          uint32_t *ciphertext_len)
{
    FILE *fp = fopen(path, "rb");
    unsigned char *ciphertext;

    if (fp == NULL) {
        perror(path);
        exit(EXIT_FAILURE);
    }

    if (fread(salt, 1, SALT_LEN, fp) != SALT_LEN ||
        fread(iv, 1, IV_LEN, fp) != IV_LEN ||
        fread(tag, 1, TAG_LEN, fp) != TAG_LEN) {
        fprintf(stderr, "Encrypted file is incomplete\n");
        fclose(fp);
        exit(EXIT_FAILURE);
    }

    *ciphertext_len = read_encrypted_file(fp);
    ciphertext = malloc(*ciphertext_len + 1);
    if (ciphertext == NULL) {
        fprintf(stderr, "Out of memory\n");
        fclose(fp);
        exit(EXIT_FAILURE);
    }

    if (fread(ciphertext, 1, *ciphertext_len, fp) != *ciphertext_len) {
        fprintf(stderr, "Encrypted file is incomplete\n");
        free(ciphertext);
        fclose(fp);
        exit(EXIT_FAILURE);
    }

    fclose(fp);
    return ciphertext;
}

static int decrypt_data(const unsigned char *ciphertext, int ciphertext_len,
                        const unsigned char key[KEY_LEN],
                        const unsigned char iv[IV_LEN],
                        const unsigned char tag[TAG_LEN],
                        unsigned char *plaintext)
{
    EVP_CIPHER_CTX *ctx;
    int len;
    int plaintext_len;
    int ok;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        handle_errors();
    }

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        handle_errors();
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) {
        handle_errors();
    }

    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        handle_errors();
    }

    if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len) != 1) {
        handle_errors();
    }
    plaintext_len = len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void *)tag) != 1) {
        handle_errors();
    }

    ok = EVP_DecryptFinal_ex(ctx, plaintext + len, &len);
    EVP_CIPHER_CTX_free(ctx);

    if (ok != 1) {
        return -1;
    }

    plaintext_len += len;
    return plaintext_len;
}

static void read_line(const char *prompt, char *buf, size_t size)
{
    size_t len;

    printf("%s", prompt);
    fflush(stdout);

    if (fgets(buf, size, stdin) == NULL) {
        fprintf(stderr, "Input error\n");
        exit(EXIT_FAILURE);
    }

    len = strlen(buf);
    if (len > 0 && buf[len - 1] == '\n') {
        buf[len - 1] = '\0';
    }
}

int main(void)
{
    char name[MAX_FIELD];
    char email[MAX_FIELD];
    char username[MAX_FIELD];
    char passwd[MAX_FIELD];
    char info[MAX_INFO];
    char *password;
    char *password_decrypt;
    unsigned char salt[SALT_LEN];
    unsigned char iv[IV_LEN];
    unsigned char key[KEY_LEN];
    unsigned char tag[TAG_LEN];
    unsigned char ciphertext[MAX_INFO];
    unsigned char decrypted[MAX_INFO + 1];
    unsigned char *loaded_ciphertext;
    int info_len;
    int ciphertext_len;
    int decrypted_len;
    uint32_t loaded_ciphertext_len;

    read_line("Site: ", name, sizeof(name));
    read_line("Email: ", email, sizeof(email));
    read_line("Username: ", username, sizeof(username));
    read_line("Password: ", passwd, sizeof(passwd));

    info_len = snprintf(info, sizeof(info),
                        "Name: %s\nEmail: %s\nUsername: %s\nPassword: %s\n",
                        name, email, username, passwd);
    if (info_len < 0 || (size_t)info_len >= sizeof(info)) {
        fprintf(stderr, "Data is too long\n");
        return EXIT_FAILURE;
    }

    password = getpass("Master password to encrypt: ");

    if (RAND_bytes(salt, SALT_LEN) != 1 || RAND_bytes(iv, IV_LEN) != 1) {
        handle_errors();
    }

    derive_key(password, salt, key);
    ciphertext_len = encrypt_data((const unsigned char *)info, info_len,
                                  key, iv, ciphertext, tag);

    save_encrypted_file(SECRET_FILE, salt, iv, tag, ciphertext,
                        (uint32_t)ciphertext_len);
    OPENSSL_cleanse(key, sizeof(key));

    printf("\nSaved encrypted data to %s\n", SECRET_FILE);

    loaded_ciphertext = load_encrypted_file(SECRET_FILE, salt, iv, tag,
                                            &loaded_ciphertext_len);

    password_decrypt = getpass("Master password to decrypt: ");
    derive_key(password_decrypt, salt, key);

    decrypted_len = decrypt_data(loaded_ciphertext, (int)loaded_ciphertext_len,
                                 key, iv, tag, decrypted);
    OPENSSL_cleanse(key, sizeof(key));
    free(loaded_ciphertext);

    if (decrypted_len < 0) {
        fprintf(stderr, "Decryption failed: wrong password\n");
        return EXIT_FAILURE;
    }

    decrypted[decrypted_len] = '\0';
    printf("\nDecrypted user info:\n%s", decrypted);

    return EXIT_SUCCESS;
}