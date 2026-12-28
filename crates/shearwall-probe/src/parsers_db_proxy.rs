//! Pure-Rust parsers for Domain 15 (PostgreSQL, Redis, Nginx/Envoy/HAProxy/Caddy,
//! Caisson `.csn`) and Domain 22 Modern Datastores (MySQL/MariaDB, MongoDB, Kafka,
//! Elasticsearch/OpenSearch, ClickHouse, Valkey/Memcached, RabbitMQ/NATS, S3/MinIO,
//! Qdrant/Milvus Vector DBs, GraphQL/gRPC, and Encrypted Backup Policies).

use std::collections::BTreeMap;

use serde_json::Value;
use shearwall_core::{ObservedFact, ObservedValue, SystemFootprint, WorkloadTag};

use crate::parsers::record_fact;
use crate::redaction::Redactor;

/// Parses PostgreSQL `postgresql.conf` and `pg_hba.conf`.
pub fn parse_postgresql(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::PostgreSql);
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    if lower_name == "pg_hba.conf" {
        let has_scram = lower.contains("scram-sha-256");
        let has_weak = lower
            .lines()
            .filter(|l| !l.trim().starts_with('#'))
            .any(|l| {
                let toks: Vec<&str> = l.split_whitespace().collect();
                toks.last()
                    .is_some_and(|m| matches!(*m, "trust" | "md5" | "password"))
            });
        record_fact(
            facts,
            redactor,
            "app.postgres_password_encryption",
            source,
            ObservedValue::Text(if has_scram && !has_weak {
                String::from("scram-sha-256")
            } else {
                String::from("weak_or_md5")
            }),
        );
        return;
    }

    if lower.contains("password_encryption") {
        let scram = lower.contains("scram-sha-256");
        record_fact(
            facts,
            redactor,
            "app.postgres_password_encryption",
            source,
            ObservedValue::Text(if scram {
                String::from("scram-sha-256")
            } else {
                String::from("md5")
            }),
        );
    }
    if lower.contains("ssl_min_protocol_version") || lower.contains("ssl =") {
        let tls13 = lower.contains("tlsv1.3");
        record_fact(
            facts,
            redactor,
            "app.postgres_ssl_min_protocol",
            source,
            ObservedValue::Text(if tls13 {
                String::from("TLSv1.3")
            } else {
                String::from("TLSv1.2_or_off")
            }),
        );
    }
    if lower.contains("pgaudit") || lower.contains("row_security") {
        let rls_audit = lower.contains("pgaudit") && !lower.contains("row_security = off");
        record_fact(
            facts,
            redactor,
            "app.postgres_rls_pgaudit",
            source,
            ObservedValue::Text(if rls_audit {
                String::from("true")
            } else {
                String::from("false")
            }),
        );
    }
}

/// Parses Redis / Valkey / Memcached configuration files (`redis.conf`, `valkey.conf`, `memcached.conf`).
pub fn parse_redis_valkey_memcached(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    if lower_name.contains("valkey") || lower_name.contains("memcached") {
        footprint.workloads.insert(WorkloadTag::ValkeyMemcached);
        let no_udp = lower.contains("-u 0")
            || lower.contains("udp_port 0")
            || lower.contains("tls-port")
            || (lower.contains("protected-mode yes") && lower.contains("bind 127.0.0.1"));
        record_fact(
            facts,
            redactor,
            "data.valkey_memcached_no_udp",
            source,
            ObservedValue::Text(if no_udp {
                String::from("enforced")
            } else {
                String::from("exposed")
            }),
        );
        if lower_name.contains("memcached") {
            return;
        }
    }

    footprint.workloads.insert(WorkloadTag::Redis);

    let bind_loopback = lower.lines().any(|l| {
        let t = l.trim();
        !t.starts_with('#')
            && t.starts_with("bind ")
            && (t.contains("127.0.0.1") || t.contains("::1"))
            && !t.contains("0.0.0.0")
    }) && !lower.contains("protected-mode no");
    record_fact(
        facts,
        redactor,
        "app.redis_bind_loopback",
        source,
        ObservedValue::Text(if bind_loopback {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    let acl_hardened = (lower.contains("user default off") || lower.contains("aclfile "))
        && (lower.contains("rename-command flushall \"\"")
            || lower.contains("rename-command config \"\"")
            || lower.contains("-@dangerous"));
    record_fact(
        facts,
        redactor,
        "app.redis_acl_hardened",
        source,
        ObservedValue::Text(if acl_hardened {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    let tls_enabled = lower.contains("tls-port ")
        && (lower.contains("port 0") || lower.contains("tls-auth-clients yes"));
    record_fact(
        facts,
        redactor,
        "app.redis_tls_enabled",
        source,
        ObservedValue::Text(if tls_enabled {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
}

/// Parses reverse proxy configurations (`nginx.conf`, `envoy.yaml`, `haproxy.cfg`, `Caddyfile`).
pub fn parse_reverse_proxy(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    if lower_name.contains("envoy") {
        footprint.workloads.insert(WorkloadTag::EnvoyProxy);
    } else {
        footprint.workloads.insert(WorkloadTag::Nginx);
    }

    let tls13_only = (lower.contains("ssl_protocols tlsv1.3;")
        || lower.contains("tls_minimum_protocol_version: tlsv1_3")
        || lower.contains("ssl-min-ver tlsv1.3")
        || lower.contains("protocols tls1.3"))
        && !lower.contains("tlsv1.0")
        && !lower.contains("tlsv1.1")
        && !lower.contains("tlsv1.2");
    record_fact(
        facts,
        redactor,
        "app.proxy_tls13_only",
        source,
        ObservedValue::Text(if tls13_only {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    if tls13_only {
        let has_pq = lower.contains("x25519mlkem768")
            || lower.contains("mlkem768")
            || lower.contains("ssl_ecdh_curve");
        record_fact(
            facts,
            redactor,
            "tls.min_version_and_ciphers",
            source,
            ObservedValue::Text(if has_pq {
                String::from("tls13_aead_pq")
            } else {
                String::from("tls13_only")
            }),
        );
    }

    let h2_rapid_reset = lower.contains("http2_max_concurrent_streams")
        || lower.contains("keepalive_requests")
        || lower.contains("max_concurrent_streams:")
        || lower.contains("tune.h2.max-concurrent-streams");
    record_fact(
        facts,
        redactor,
        "app.http2_rapid_reset_mitigated",
        source,
        ObservedValue::Text(if h2_rapid_reset {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    let anti_smuggle = lower.contains("ignore_invalid_headers on")
        || lower.contains("underscores_in_headers off")
        || lower.contains("stream_error_on_invalid_http_message: true")
        || (!lower.contains("option accept-invalid-http-request")
            && lower.contains("reject_http_smuggling"))
        || (lower.contains("merge_slashes on") && lower.contains("large_client_header_buffers"));
    record_fact(
        facts,
        redactor,
        "app.http_smuggling_hardened",
        source,
        ObservedValue::Text(if anti_smuggle {
            String::from("true")
        } else {
            String::from("false")
        }),
    );

    let has_hsts = lower.contains("strict-transport-security");
    let has_csp = lower.contains("content-security-policy");
    let has_nosniff = lower.contains("x-content-type-options");
    let headers_ok = has_hsts && has_csp && has_nosniff;
    record_fact(
        facts,
        redactor,
        "app.security_headers_present",
        source,
        ObservedValue::Text(if headers_ok {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
    if has_hsts && (lower.contains("includesubdomains") || lower.contains("preload")) {
        record_fact(
            facts,
            redactor,
            "tls.hsts_caa_ct",
            source,
            ObservedValue::Text(String::from("enforced")),
        );
    }

    let body_bounded = lower.contains("client_max_body_size")
        || lower.contains("client_body_buffer_size")
        || lower.contains("per_connection_buffer_limit_bytes")
        || lower.contains("max_request_body");
    record_fact(
        facts,
        redactor,
        "app.proxy_body_limit_bounded",
        source,
        ObservedValue::Text(if body_bounded {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
}

/// Parses CAISSON `.csn` boundary-guard and C7 declassifier specifications.
pub fn parse_caisson_csn(
    source: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    footprint.workloads.insert(WorkloadTag::CaissonLangSec);
    let lower = content.to_ascii_lowercase();
    let is_guard = (lower.contains("guard ") || lower.contains("declassifier "))
        && lower.contains("bounds")
        && lower.contains("rules");
    record_fact(
        facts,
        redactor,
        "app.caisson_guard_active",
        source,
        ObservedValue::Text(if is_guard {
            String::from("true")
        } else {
            String::from("false")
        }),
    );
    if lower.contains("reject_http_smuggling") {
        record_fact(
            facts,
            redactor,
            "app.http_smuggling_hardened",
            source,
            ObservedValue::Text(String::from("true")),
        );
    }
    if lower.contains("max_fuel") {
        footprint.workloads.insert(WorkloadTag::WasmRuntime);
        record_fact(
            facts,
            redactor,
            "wasm.fuel_and_epoch_interruption",
            source,
            ObservedValue::Text(String::from("enforced")),
        );
    }
    if lower.contains("declassifier ") && lower.contains("output_schema") {
        footprint.workloads.insert(WorkloadTag::WasmRuntime);
        record_fact(
            facts,
            redactor,
            "wasm.zero_import_pure_transducer",
            source,
            ObservedValue::Text(String::from("enforced")),
        );
    }
}

/// Parses Domain 22 modern datastore configurations (MySQL, MongoDB, Kafka, Elasticsearch,
/// ClickHouse, RabbitMQ/NATS, S3/MinIO, Vector DBs, GraphQL/gRPC, Backups).
pub fn parse_modern_datastore(
    source: &str,
    file_name: &str,
    content: &str,
    footprint: &mut SystemFootprint,
    facts: &mut BTreeMap<String, ObservedFact>,
    redactor: &mut Redactor,
) {
    let lower_name = file_name.to_ascii_lowercase();
    let lower = content.to_ascii_lowercase();

    // MySQL / MariaDB (`my.cnf`, `mysqld.cnf`)
    if lower_name == "my.cnf" || lower_name.contains("mysql") || lower_name.contains("mariadb") {
        footprint.workloads.insert(WorkloadTag::MySql);
        let auth_tls_ok = lower.contains("local_infile=0")
            || lower.contains("local_infile = 0")
            || (lower.contains("require_secure_transport") && lower.contains("tlsv1.3"));
        record_fact(
            facts,
            redactor,
            "data.mysql_auth_tls_local_infile",
            source,
            ObservedValue::Text(if auth_tls_ok {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        let tde_audit = (lower.contains("keyring") || lower.contains("default_table_encryption"))
            && lower.contains("audit");
        record_fact(
            facts,
            redactor,
            "data.mysql_tde_audit_roles",
            source,
            ObservedValue::Text(if tde_audit {
                String::from("enforced")
            } else {
                String::from("disabled")
            }),
        );
        return;
    }

    // MongoDB (`mongod.conf`)
    if lower_name.contains("mongod") || lower_name.contains("mongodb") {
        footprint.workloads.insert(WorkloadTag::MongoDb);
        let scram_tls = lower.contains("authorization: enabled")
            && (lower.contains("mode: requiretls") || lower.contains("tls:"))
            && !lower.contains("bindip: 0.0.0.0");
        record_fact(
            facts,
            redactor,
            "data.mongodb_scram_tls_bind",
            source,
            ObservedValue::Text(if scram_tls {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        let no_js_csfle = lower.contains("javascriptenabled: false")
            && (lower.contains("enableencryption: true") || lower.contains("csfle"));
        record_fact(
            facts,
            redactor,
            "data.mongodb_csfle_no_js",
            source,
            ObservedValue::Text(if no_js_csfle {
                String::from("enforced")
            } else {
                String::from("disabled")
            }),
        );
        return;
    }

    // Apache Kafka (`server.properties`, `kafka*.properties`)
    if lower_name == "server.properties" || lower_name.contains("kafka") {
        footprint.workloads.insert(WorkloadTag::Kafka);
        let sasl_acl = (lower.contains("sasl_ssl") || lower.contains("ssl.client.auth=required"))
            && lower.contains("allow.everyone.if.no.acl.found=false");
        record_fact(
            facts,
            redactor,
            "data.kafka_sasl_mtls_acl_deny",
            source,
            ObservedValue::Text(if sasl_acl {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        let kraft_quotas = lower.contains("process.roles=")
            && (lower.contains("quota") || lower.contains("audit"));
        record_fact(
            facts,
            redactor,
            "data.kafka_kraft_quotas_audit",
            source,
            ObservedValue::Text(if kraft_quotas {
                String::from("enforced")
            } else {
                String::from("disabled")
            }),
        );
        return;
    }

    // Elasticsearch / OpenSearch (`elasticsearch.yml`, `opensearch.yml`)
    if lower_name.contains("elasticsearch") || lower_name.contains("opensearch") {
        footprint.workloads.insert(WorkloadTag::Elasticsearch);
        let sec_mtls = (lower.contains("xpack.security.enabled: true")
            || lower.contains("plugins.security.disabled: false"))
            && lower.contains("ssl.enabled: true")
            && !lower.contains("anonymous_enabled: true");
        record_fact(
            facts,
            redactor,
            "data.es_security_mtls_no_anon",
            source,
            ObservedValue::Text(if sec_mtls {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        let sandbox_audit = lower.contains("audit.enabled: true")
            && (lower.contains("script.allowed_types: none")
                || lower.contains("painless")
                || lower.contains("script.disable_dynamic: true"));
        record_fact(
            facts,
            redactor,
            "data.es_painless_sandbox_audit",
            source,
            ObservedValue::Text(if sandbox_audit {
                String::from("enforced")
            } else {
                String::from("disabled")
            }),
        );
        return;
    }

    // ClickHouse (`clickhouse*.xml` / `clickhouse*.yaml`)
    if lower_name.contains("clickhouse") {
        footprint.workloads.insert(WorkloadTag::ClickHouse);
        let hardened = (lower.contains("https_port") || lower.contains("tcp_port_secure"))
            && (lower.contains("access_management") || lower.contains("rbac"))
            && lower.contains("quota");
        record_fact(
            facts,
            redactor,
            "data.clickhouse_rbac_tls_quotas",
            source,
            ObservedValue::Text(if hardened {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        return;
    }

    // RabbitMQ / NATS (`rabbitmq.conf`, `nats.conf`)
    if lower_name.contains("rabbitmq") || lower_name.contains("nats") {
        footprint.workloads.insert(WorkloadTag::AmqpNats);
        let hardened = (lower.contains("tls") || lower.contains("ssl_options"))
            && (lower.contains("loopback_users.guest = true")
                || lower.contains("authorization")
                || lower.contains("nkey")
                || lower.contains("jwt"));
        record_fact(
            facts,
            redactor,
            "data.amqp_nats_auth_tls",
            source,
            ObservedValue::Text(if hardened {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        return;
    }

    // Object Store / MinIO / S3 (`object-store.json`, `minio.env`, `s3-policy.json`)
    if lower_name.contains("minio")
        || lower_name.contains("object-store")
        || lower_name.contains("s3-policy")
    {
        footprint.workloads.insert(WorkloadTag::ObjectStoreS3);
        let worm_kms = (lower.contains("object_lock")
            || lower.contains("compliance")
            || lower.contains("worm"))
            && (lower.contains("kms") || lower.contains("sse-kms"));
        record_fact(
            facts,
            redactor,
            "data.object_store_worm_kms",
            source,
            ObservedValue::Text(if worm_kms {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        return;
    }

    // Vector DB (`qdrant.yaml`, `milvus.yaml`, `vector-db.yaml`)
    if lower_name.contains("qdrant")
        || lower_name.contains("milvus")
        || lower_name.contains("vector-db")
    {
        footprint.workloads.insert(WorkloadTag::VectorDb);
        let isolated = (lower.contains("api_key") || lower.contains("authorization"))
            && (lower.contains("tls") || lower.contains("enable_tls: true"))
            && (lower.contains("tenant") || lower.contains("rbac"));
        record_fact(
            facts,
            redactor,
            "data.vector_db_tenant_isolation",
            source,
            ObservedValue::Text(if isolated {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        return;
    }

    // GraphQL / gRPC (`graphql.json`, `grpc.yaml`, `grpc-policy.json`)
    if lower_name.contains("graphql") {
        footprint.workloads.insert(WorkloadTag::GraphQlGrpc);
        let ok = (lower.contains("introspection\": false")
            || lower.contains("introspection: false"))
            && (lower.contains("max_depth") || lower.contains("query_complexity"));
        record_fact(
            facts,
            redactor,
            "data.graphql_depth_no_introspection",
            source,
            ObservedValue::Text(if ok {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        return;
    }
    if lower_name.contains("grpc") {
        footprint.workloads.insert(WorkloadTag::GraphQlGrpc);
        let ok = (lower.contains("mtls") || lower.contains("require_and_verify_client_cert"))
            && (lower.contains("reflection: false") || lower.contains("reflection\": false"));
        record_fact(
            facts,
            redactor,
            "data.grpc_mtls_no_reflection",
            source,
            ObservedValue::Text(if ok {
                String::from("enforced")
            } else {
                String::from("permissive")
            }),
        );
        return;
    }

    // Encrypted immutable backups (`backup-policy.json`, `backup.toml`)
    if lower_name.contains("backup") {
        let ok = if let Ok(val) = serde_json::from_str::<Value>(content) {
            val.get("encrypted").and_then(Value::as_bool) == Some(true)
                && val.get("immutable_worm").and_then(Value::as_bool) == Some(true)
                && val.get("restore_drill_verified").and_then(Value::as_bool) == Some(true)
        } else {
            lower.contains("encrypted = true")
                && lower.contains("immutable = true")
                && lower.contains("restore_tested = true")
        };
        record_fact(
            facts,
            redactor,
            "data.backups_encrypted_immutable_tested",
            source,
            ObservedValue::Text(if ok {
                String::from("enforced")
            } else {
                String::from("unverified")
            }),
        );
    }
}
