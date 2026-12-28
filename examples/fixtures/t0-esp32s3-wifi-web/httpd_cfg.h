/* Unhardened embedded HTTP web server configuration for ESP32-S3 */
#ifndef HTTPD_CFG_H
#define HTTPD_CFG_H

#define HTTPD_ENABLE_PLAINTEXT_HTTP     1
#define HTTPD_USE_HTTPS_ONLY            0
#define HTTPD_STRICT_HOST_CHECK         0
#define HTTPD_STRICT_CONTENT_LENGTH     0
#define HTTPD_DEFAULT_PASSWORD          "admin"
#define HTTPD_CONST_TIME_AUTH           0
#define HTTPD_AUTH_LOCKOUT_MAX_ATTEMPTS 0
#define HTTPD_CSRF_TOKEN_REQUIRED       0
#define HTTPD_MAX_BODY_BYTES            1048576
#define HTTPD_CAPTIVE_PORTAL_TIMEOUT_S  3600
#define SW_FI_REDUNDANT_CHECKS          0

#endif /* HTTPD_CFG_H */
