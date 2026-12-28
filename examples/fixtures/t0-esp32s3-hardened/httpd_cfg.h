/* Hardened embedded HTTPS web server policy for ESP32-S3 */
#ifndef HTTPD_CFG_H
#define HTTPD_CFG_H

#define HTTPD_ENABLE_PLAINTEXT_HTTP     0
#define HTTPD_USE_HTTPS_ONLY            1
#define HTTPD_STRICT_HOST_CHECK         1
#define HTTPD_STRICT_CONTENT_LENGTH     1
#define HTTPD_CONST_TIME_AUTH           1
#define HTTPD_AUTH_LOCKOUT_MAX_ATTEMPTS 5
#define HTTPD_CSRF_TOKEN_REQUIRED       1
#define HTTPD_MAX_BODY_BYTES            8192
#define HTTPD_CAPTIVE_PORTAL_TIMEOUT_S  300
#define SW_FI_REDUNDANT_CHECKS          1

#endif /* HTTPD_CFG_H */
