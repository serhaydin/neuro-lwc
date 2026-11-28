#include <stdio.h>

int run_ascon_tests(void);
int run_aes_gcm_tests(void);
int run_crypto_benchmark(void);

void app_main(void)
{
    puts("\n=== Ascon-AEAD128 ===");
    const int ascon_result = run_ascon_tests();
    printf("Ascon test suite: %s\n", ascon_result == 0 ? "PASS" : "FAIL");

    puts("\n=== AES-128-GCM ===");
    const int aes_gcm_result = run_aes_gcm_tests();
    printf("AES-GCM test suite: %s\n", aes_gcm_result == 0 ? "PASS" : "FAIL");

    if (ascon_result == 0 && aes_gcm_result == 0) {
    puts("\n=== ESP32 benchmark ===");
    run_crypto_benchmark();
    }
}