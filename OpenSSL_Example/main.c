
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

// ==================== CAESAR CIPHER ====================

void caesarEncrypt(char *text, int shift) {
    for (int i = 0; text[i] != '\0'; i++) {
        if (isalpha(text[i])) {
            char base = isupper(text[i]) ? 'A' : 'a';
            text[i] = ((text[i] - base + shift) % 26) + base;
        }
    }
}

void caesarDecrypt(char *text, int shift) {
    caesarEncrypt(text, 26 - shift);  // Decrypt is just encrypt with reverse shift
}

// ==================== SUBSTITUTION CIPHER ====================

void substitutionEncrypt(char *text, const char *key) {
    // Key must be 26 characters (a-z mapping)
    for (int i = 0; text[i] != '\0'; i++) {
        if (isalpha(text[i])) {
            if (isupper(text[i])) {
                text[i] = toupper(key[text[i] - 'A']);
            } else {
                text[i] = tolower(key[text[i] - 'a']);
            }
        }
    }
}

void substitutionDecrypt(char *text, const char *key) {
    // Create reverse key
    char reverseKey[27];
    for (int i = 0; i < 26; i++) {
        reverseKey[tolower(key[i]) - 'a'] = 'a' + i;
    }
    reverseKey[26] = '\0';
    
    substitutionEncrypt(text, reverseKey);
}

// ==================== VIGENERE CIPHER ====================

void vigenereEncrypt(char *text, const char *key) {
    int keyLen = strlen(key);
    int keyIndex = 0;
    
    for (int i = 0; text[i] != '\0'; i++) {
        if (isalpha(text[i])) {
            char base = isupper(text[i]) ? 'A' : 'a';
            int shift = toupper(key[keyIndex % keyLen]) - 'A';
            text[i] = ((text[i] - base + shift) % 26) + base;
            keyIndex++;
        }
    }
}

void vigenereDecrypt(char *text, const char *key) {
    int keyLen = strlen(key);
    int keyIndex = 0;
    
    for (int i = 0; text[i] != '\0'; i++) {
        if (isalpha(text[i])) {
            char base = isupper(text[i]) ? 'A' : 'a';
            int shift = toupper(key[keyIndex % keyLen]) - 'A';
            text[i] = ((text[i] - base - shift + 26) % 26) + base;
            keyIndex++;
        }
    }
}

// ==================== XOR CIPHER ====================

void xorEncrypt(char *text, const char *key) {
    int keyLen = strlen(key);
    for (int i = 0; text[i] != '\0'; i++) {
        text[i] = text[i] ^ key[i % keyLen];
    }
}

void xorDecrypt(char *text, const char *key) {
    xorEncrypt(text, key);  // XOR is symmetric
}

// ==================== RAIL FENCE CIPHER ====================

void railFenceEncrypt(char *text, int rails) {
    int len = strlen(text);
    char **fence = malloc(rails * sizeof(char *));
    for (int i = 0; i < rails; i++) {
        fence[i] = malloc((len + 1) * sizeof(char));
        memset(fence[i], '\0', len + 1);
    }
    
    int row = 0, col = 0;
    int direction = 1;  // 1 for down, -1 for up
    
    // Build the fence pattern
    for (int i = 0; i < len; i++) {
        fence[row][col++] = text[i];
        
        if (row == 0) {
            direction = 1;
        } else if (row == rails - 1) {
            direction = -1;
        }
        row += direction;
    }
    
    // Read off the fence row by row
    int index = 0;
    for (int i = 0; i < rails; i++) {
        for (int j = 0; fence[i][j] != '\0'; j++) {
            text[index++] = fence[i][j];
        }
    }
    
    // Free memory
    for (int i = 0; i < rails; i++) {
        free(fence[i]);
    }
    free(fence);
}

void railFenceDecrypt(char *text, int rails) {
    int len = strlen(text);
    char **fence = malloc(rails * sizeof(char *));
    for (int i = 0; i < rails; i++) {
        fence[i] = malloc((len + 1) * sizeof(char));
        memset(fence[i], '\0', len + 1);
    }
    
    // Mark positions
    int row = 0, col = 0;
    int direction = 1;
    for (int i = 0; i < len; i++) {
        fence[row][col++] = '*';
        if (row == 0) direction = 1;
        else if (row == rails - 1) direction = -1;
        row += direction;
    }
    
    // Fill in the text
    int index = 0;
    for (int i = 0; i < rails; i++) {
        for (int j = 0; fence[i][j] != '\0'; j++) {
            if (fence[i][j] == '*') {
                fence[i][j] = text[index++];
            }
        }
    }
    
    // Read in zigzag pattern
    row = 0; col = 0; direction = 1;
    for (int i = 0; i < len; i++) {
        text[i] = fence[row][col++];
        if (row == 0) direction = 1;
        else if (row == rails - 1) direction = -1;
        row += direction;
    }
    
    for (int i = 0; i < rails; i++) {
        free(fence[i]);
    }
    free(fence);
}

// ==================== ATBASH CIPHER ====================

void atbashCipher(char *text) {
    for (int i = 0; text[i] != '\0'; i++) {
        if (isalpha(text[i])) {
            if (isupper(text[i])) {
                text[i] = 'Z' - (text[i] - 'A');
            } else {
                text[i] = 'z' - (text[i] - 'a');
            }
        }
    }
}

// ==================== MAIN DEMO ====================

int main(void) {
    char text[256];
    
    printf("=== ENCRYPTION LIBRARY DEMO ===\n\n");
    
    // Caesar Cipher
    printf("--- CAESAR CIPHER (shift 3) ---\n");
    strcpy(text, "Hello World");
    printf("Original: %s\n", text);
    caesarEncrypt(text, 3);
    printf("Encrypted: %s\n", text);
    caesarDecrypt(text, 3);
    printf("Decrypted: %s\n\n", text);
    
    // Substitution Cipher
    printf("--- SUBSTITUTION CIPHER ---\n");
    strcpy(text, "Hello World");
    const char *subKey = "qwertyuiopasdfghjklzxcvbnm";
    printf("Original: %s\n", text);
    printf("Key: %s\n", subKey);
    substitutionEncrypt(text, subKey);
    printf("Encrypted: %s\n", text);
    substitutionDecrypt(text, subKey);
    printf("Decrypted: %s\n\n", text);
    
    // Vigenere Cipher
    printf("--- VIGENERE CIPHER ---\n");
    strcpy(text, "Hello World");
    const char *vigKey = "KEY";
    printf("Original: %s\n", text);
    printf("Key: %s\n", vigKey);
    vigenereEncrypt(text, vigKey);
    printf("Encrypted: %s\n", text);
    vigenereDecrypt(text, vigKey);
    printf("Decrypted: %s\n\n", text);
    
    // XOR Cipher
    printf("--- XOR CIPHER ---\n");
    strcpy(text, "Hello");
    const char *xorKey = "SECRET";
    printf("Original: %s\n", text);
    printf("Key: %s\n", xorKey);
    xorEncrypt(text, xorKey);
    printf("Encrypted (hex): ");
    for (int i = 0; text[i] != '\0'; i++) {
        printf("%02X ", (unsigned char)text[i]);
    }
    printf("\n");
    xorDecrypt(text, xorKey);
    printf("Decrypted: %s\n\n", text);
    
    // Rail Fence
    printf("--- RAIL FENCE CIPHER (3 rails) ---\n");
    strcpy(text, "HELLOWORLD");
    printf("Original: %s\n", text);
    railFenceEncrypt(text, 3);
    printf("Encrypted: %s\n", text);
    railFenceDecrypt(text, 3);
    printf("Decrypted: %s\n\n", text);
    
    // Atbash
    printf("--- ATBASH CIPHER ---\n");
    strcpy(text, "Hello World");
    printf("Original: %s\n", text);
    atbashCipher(text);
    printf("Encrypted: %s\n", text);
    atbashCipher(text);  // Symmetric
    printf("Decrypted: %s\n\n", text);
    
    return 0;
}