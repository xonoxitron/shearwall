/* Hardened mbedTLS configuration for 512 KiB SRAM ESP32-S3 Wi-Fi Web Server */
#ifndef MBEDTLS_CONFIG_H
#define MBEDTLS_CONFIG_H

/* TLS 1.3 AEAD-only with SRAM-bounded 4 KiB I/O buffers */
#define MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_GCM_C
#define MBEDTLS_CHACHAPOLY_C
#undef MBEDTLS_CIPHER_MODE_CBC
#undef MBEDTLS_SHA1_C
#define MBEDTLS_SSL_IN_CONTENT_LEN      4096
#define MBEDTLS_SSL_OUT_CONTENT_LEN     4096

/* Mandatory peer certificate validation with SPKI pinning & explicit key zeroization */
#define MBEDTLS_SSL_VERIFY_REQUIRED
#define SHEARWALL_SPKI_PIN_REQUIRED
#define MBEDTLS_PLATFORM_ZEROIZE_ALT

#endif /* MBEDTLS_CONFIG_H */
