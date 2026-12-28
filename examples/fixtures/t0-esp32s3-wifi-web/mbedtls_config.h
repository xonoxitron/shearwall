/* Unhardened default mbedTLS configuration for ESP32-S3 Wi-Fi Web Server */
#ifndef MBEDTLS_CONFIG_H
#define MBEDTLS_CONFIG_H

/* Legacy TLS 1.2 with CBC and SHA-1 enabled, 16 KiB unconstrained record buffers */
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_CIPHER_MODE_CBC
#define MBEDTLS_SHA1_C
#define MBEDTLS_SSL_IN_CONTENT_LEN      16384
#define MBEDTLS_SSL_OUT_CONTENT_LEN     16384

#endif /* MBEDTLS_CONFIG_H */
