//! Tier 0 Bare-Metal MCU & RTOS hardening emitters (Targets 1 through 5):
//! `sdkconfig.defaults`, `prj.conf`, `lwipopts.h`, `mbedtls_config.h`, and `hardening_policy.h`.

use std::fmt::Write;

use shearwall_core::{Architecture, HardeningProfile, WorkloadTag};

use crate::error::EmitError;
use crate::types::{EmitContext, EmitTarget, EmittedArtifact};
use crate::util::{c_string_escape, collect_playbook_snippets, format_unix_iso8601, short_digest};

/// Target 1: Emits an ESP-IDF `sdkconfig.defaults` tailored to the target MCU footprint,
/// SRAM/Flash resource envelope, Wi-Fi client compatibility, and eFuse quorum gates.
pub fn emit_esp_sdkconfig(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let mcu = fp.mcu_family.as_deref().unwrap_or("esp32-s3");
    let sram_constrained = fp.resource_budget.is_sram_constrained(512);
    let flash_constrained = fp.resource_budget.is_flash_constrained(4096);
    let release_fuses_authorized = fp.constraints.allow_irreversible_fuses
        && fp.constraints.has_human_quorum_seal
        && !fp.has_workload(WorkloadTag::DevDebugUnit);
    let legacy_wifi = fp.has_workload(WorkloadTag::LegacyWifiClients);
    let tls_content_len: u32 = if sram_constrained { 4096 } else { 8192 };
    let paranoid = fp.profile.includes(HardeningProfile::L3Paranoid);

    let mut warnings = Vec::new();
    if !release_fuses_authorized {
        warnings.push(String::from(
            "Irreversible eFuse release locks (Flash Encryption Release Mode and permanent ROM DL disable) are staged behind RequiresHumanQuorum (IntentSeal/v1).",
        ));
    }

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# SHEARWALL Tier 0 ESP-IDF Hardening Profile (sdkconfig.defaults)"
    );
    let _ = writeln!(
        out,
        "# Target MCU: {mcu} | Tier: {} | Profile: {} | Generated: {}",
        fp.tier.short_code(),
        ctx.assessment.profile.slug(),
        format_unix_iso8601(ctx.effective_timestamp())
    );
    let _ = writeln!(
        out,
        "# Snapshot BLAKE3: {} | SRAM KiB: {:?} | Flash KiB: {:?}",
        short_digest(&ctx.snapshot.blake3_digest, 16),
        fp.resource_budget.sram_kib,
        fp.resource_budget.flash_kib
    );
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "# 1. Hardware Root of Trust & Secure Boot v2 (RSA-PSS/ECDSA)"
    );
    let _ = writeln!(out, "CONFIG_SECURE_BOOT=y");
    let _ = writeln!(out, "CONFIG_SECURE_BOOT_V2_ENABLED=y");
    let _ = writeln!(out, "CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES=y");
    let _ = writeln!(out, "CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT=n");
    let _ = writeln!(out, "CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC=n");
    let _ = writeln!(out, "CONFIG_SECURE_BOOT_ALLOW_JTAG=n");
    let _ = writeln!(out, "CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y");
    let _ = writeln!(out, "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y");
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "# 2. Flash Encryption (AES-XTS) & eFuse Quorum Staging"
    );
    let _ = writeln!(out, "CONFIG_SECURE_FLASH_ENC_ENABLED=y");
    if flash_constrained {
        let _ = writeln!(
            out,
            "# [BUDGET-ADAPTED] Flash <= 4096 KiB: AES-128-XTS selected"
        );
        let _ = writeln!(out, "CONFIG_SECURE_FLASH_ENCRYPTION_AES128=y");
    } else {
        let _ = writeln!(out, "CONFIG_SECURE_FLASH_ENCRYPTION_AES256=y");
    }
    if release_fuses_authorized {
        let _ = writeln!(
            out,
            "# [QUORUM-VERIFIED] Irreversible release fuses enabled under IntentSeal/v1"
        );
        let _ = writeln!(out, "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y");
        let _ = writeln!(out, "CONFIG_SECURE_FLASH_REQUIRE_ALREADY_ENABLED=y");
        let _ = writeln!(out, "CONFIG_SECURE_DISABLE_ROM_DL_MODE=y");
        let _ = writeln!(out, "CONFIG_SECURE_BOOT_DISABLE_FAST_WAKE=n");
    } else {
        let _ = writeln!(
            out,
            "# [GATED: RequiresHumanQuorum] Development staging mode active until IntentSeal/v1 approval"
        );
        let _ = writeln!(out, "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT=y");
        let _ = writeln!(out, "# CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y");
        let _ = writeln!(out, "# CONFIG_SECURE_DISABLE_ROM_DL_MODE=y");
        let _ = writeln!(out, "CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y");
    }
    let _ = writeln!(out, "CONFIG_NVS_ENCRYPTION=y");
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "# 3. Debug Lockout, JTAG & Bootloader Surface Reduction"
    );
    let _ = writeln!(out, "CONFIG_ESP_SYSTEM_ALLOW_RTC_FAST_MEM_AS_HEAP=n");
    if paranoid {
        let _ = writeln!(out, "CONFIG_BOOTLOADER_LOG_LEVEL_NONE=y");
        let _ = writeln!(out, "CONFIG_LOG_DEFAULT_LEVEL_ERROR=y");
    } else {
        let _ = writeln!(out, "CONFIG_BOOTLOADER_LOG_LEVEL_WARN=y");
        let _ = writeln!(out, "CONFIG_LOG_DEFAULT_LEVEL_WARN=y");
    }
    let _ = writeln!(out, "CONFIG_ESP_COREDUMP_ENABLE_NONE=y");
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "# 4. Wi-Fi WPA3-SAE & Protected Management Frames (802.11w)"
    );
    let _ = writeln!(out, "CONFIG_ESP_WIFI_WPA3_SAE=y");
    let _ = writeln!(out, "CONFIG_ESP_WIFI_WPA3_SAE_PWE_HASH_TO_ELEMENT=y");
    let _ = writeln!(out, "CONFIG_ESP_WIFI_FRAGATTACKS_MITIGATION=y");
    let _ = writeln!(out, "CONFIG_ESP_WIFI_GMAC_SUPPORT=y");
    let _ = writeln!(out, "CONFIG_ESP_WIFI_GCMP_SUPPORT=y");
    let _ = writeln!(out, "CONFIG_ESP_WIFI_SPP_ENABLED=y");
    if legacy_wifi {
        let _ = writeln!(
            out,
            "# [CONFLICT-DAG ADAPTED] legacy_wifi_clients detected: PMF capable, WPA2/WPA3 transition permitted"
        );
        let _ = writeln!(out, "CONFIG_ESP_WIFI_PMF_REQUIRED=n");
    } else {
        let _ = writeln!(out, "CONFIG_ESP_WIFI_PMF_REQUIRED=y");
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "# 5. mbedTLS TLS 1.3, Hardware Crypto & SRAM Envelope");
    let _ = writeln!(out, "CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y");
    let _ = writeln!(
        out,
        "CONFIG_MBEDTLS_SSL_PROTO_TLS1_2={}",
        if paranoid { "n" } else { "y" }
    );
    let _ = writeln!(out, "CONFIG_MBEDTLS_SSL_PROTO_DTLS=n");
    let _ = writeln!(out, "CONFIG_MBEDTLS_HARDWARE_AES=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_HARDWARE_SHA=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_HARDWARE_MPI=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_GCM_C=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_CHACHAPOLY_C=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_SHA1_C=n");
    let _ = writeln!(out, "CONFIG_MBEDTLS_DES_C=n");
    let _ = writeln!(out, "CONFIG_MBEDTLS_RC4_DISABLED=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_CIPHER_MODE_CBC=n");
    let _ = writeln!(out, "CONFIG_MBEDTLS_DYNAMIC_BUFFER=y");
    let _ = writeln!(
        out,
        "# [SRAM-ADAPTED] Content length bounded to {tls_content_len} bytes for target RAM envelope"
    );
    let _ = writeln!(out, "CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN={tls_content_len}");
    let _ = writeln!(out, "CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN={tls_content_len}");
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "# 6. Memory Safety, Stack Protector, Heap Poisoning & Brownout"
    );
    let _ = writeln!(out, "CONFIG_ESP_SYSTEM_MEMPROT_FEATURE=y");
    let _ = writeln!(out, "CONFIG_ESP_SYSTEM_MEMPROT_FEATURE_LOCK=y");
    let _ = writeln!(out, "CONFIG_ESP_RNG_HEALTH_CHECK=y");
    let _ = writeln!(out, "CONFIG_COMPILER_STACK_CHECK_MODE_STRONG=y");
    let _ = writeln!(out, "CONFIG_COMPILER_AUTO_VAR_INIT_ZERO=y");
    let _ = writeln!(out, "CONFIG_COMPILER_OPTIMIZATION_CHECKS_SILENT=n");
    let _ = writeln!(out, "CONFIG_HEAP_POISONING_COMPREHENSIVE=y");
    let _ = writeln!(out, "CONFIG_HEAP_CORRUPTION_DETECTION=y");
    let _ = writeln!(out, "CONFIG_FREERTOS_CHECK_STACKOVERFLOW_CANARY=y");
    let _ = writeln!(out, "CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK=y");
    let _ = writeln!(out, "CONFIG_ESP_BROWNOUT_DET=y");
    let _ = writeln!(out, "CONFIG_ESP_BROWNOUT_DET_LVL_SEL_7=y");
    let _ = writeln!(out, "CONFIG_ESP_TASK_WDT_EN=y");
    let _ = writeln!(out, "CONFIG_ESP_TASK_WDT_PANIC=y");

    let snippets = collect_playbook_snippets(ctx, &["sdkconfig", "esp-sdkconfig"]);
    if !snippets.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "# 7. Playbook Control-Specific Directives");
        for (step, rem) in snippets {
            let _ = writeln!(out, "# [{}] {}", step.control_id, step.title);
            let _ = writeln!(out, "{}", rem.snippet.trim());
        }
    }

    Ok(EmittedArtifact::new(
        EmitTarget::EspSdkconfig,
        "sdkconfig.defaults",
        Some(String::from("sdkconfig.defaults")),
        "text/plain",
        out,
    )
    .with_warnings(warnings))
}

/// Target 2: Emits a hardened Zephyr RTOS `prj.conf` (MCUboot signed OTA, MPU/PMP stack guard,
/// TLS 1.3, hardware TRNG, TrustZone-M when present, and minimal attack surface).
pub fn emit_zephyr_prj_conf(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let is_riscv = matches!(fp.arch, Architecture::Riscv32 | Architecture::Riscv64);
    let has_tzm = fp.has_workload(WorkloadTag::TrustZoneM) || fp.arch == Architecture::Armv8m;
    let sram_constrained = fp.resource_budget.is_sram_constrained(512);
    let tls_max_len: u32 = if sram_constrained { 4096 } else { 8192 };
    let paranoid = fp.profile.includes(HardeningProfile::L3Paranoid);

    let mut out = String::with_capacity(3072);
    let _ = writeln!(
        out,
        "# SHEARWALL Tier 0 Zephyr RTOS Hardening Profile (prj.conf)"
    );
    let _ = writeln!(
        out,
        "# Arch: {:?} | Profile: {} | Snapshot BLAKE3: {} | Generated: {}",
        fp.arch,
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16),
        format_unix_iso8601(ctx.effective_timestamp())
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "# 1. MCUboot Signed OTA & Anti-Rollback");
    let _ = writeln!(out, "CONFIG_BOOTLOADER_MCUBOOT=y");
    let _ = writeln!(out, "CONFIG_IMG_MANAGER=y");
    let _ = writeln!(out, "CONFIG_MCUBOOT_IMG_MANAGER=y");
    let _ = writeln!(out, "CONFIG_IMG_ENABLE_IMAGE_CHECK=y");
    let _ = writeln!(out, "CONFIG_MCUBOOT_DOWNGRADE_PREVENTION=y");
    let _ = writeln!(
        out,
        "# Inject offline signing key via CMake (-DCONFIG_MCUBOOT_SIGNATURE_KEY_FILE=...)"
    );
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "# 2. Hardware Memory Protection, Stack Guard & Userspace"
    );
    if is_riscv {
        let _ = writeln!(out, "CONFIG_RISCV_PMP=y");
        let _ = writeln!(out, "CONFIG_PMP_STACK_GUARD=y");
    } else {
        let _ = writeln!(out, "CONFIG_ARM_MPU=y");
        let _ = writeln!(out, "CONFIG_MPU_STACK_GUARD=y");
        let _ = writeln!(out, "CONFIG_MPU_ALLOW_FLASH_WRITE=n");
    }
    let _ = writeln!(out, "CONFIG_HW_STACK_PROTECTION=y");
    let _ = writeln!(out, "CONFIG_STACK_CANARIES=y");
    let _ = writeln!(out, "CONFIG_STACK_SENTINEL=y");
    let _ = writeln!(out, "CONFIG_USERSPACE=y");
    let _ = writeln!(out, "CONFIG_THREAD_STACK_INFO=y");
    if has_tzm {
        let _ = writeln!(out);
        let _ = writeln!(out, "# 2b. Arm TrustZone-M / TF-M Isolation");
        let _ = writeln!(out, "CONFIG_BUILD_WITH_TFM=y");
        let _ = writeln!(out, "CONFIG_TFM_PROFILE_TYPE_MEDIUM=y");
        let _ = writeln!(out, "CONFIG_PSA_CRYPTO_C=y");
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "# 3. mbedTLS TLS 1.3 & PSA Cryptography");
    let _ = writeln!(out, "CONFIG_MBEDTLS=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_BUILTIN=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_PSA_CRYPTO_C=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_TLS_VERSION_1_3=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_CIPHER_GCM_ENABLED=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_CHACHA20_C=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_POLY1305_C=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED=y");
    let _ = writeln!(out, "CONFIG_MBEDTLS_SHA1_C=n");
    let _ = writeln!(out, "CONFIG_MBEDTLS_SSL_MAX_CONTENT_LEN={tls_max_len}");
    let _ = writeln!(out, "CONFIG_NET_SOCKETS_SOCKOPT_TLS=y");
    let _ = writeln!(out);

    let _ = writeln!(out, "# 4. Hardware TRNG / CSPRNG Entropy");
    let _ = writeln!(out, "CONFIG_ENTROPY_GENERATOR=y");
    let _ = writeln!(out, "CONFIG_CSPRNG_ENABLED=y");
    let _ = writeln!(out, "CONFIG_HARDWARE_DEVICE_CS_GENERATOR=y");
    let _ = writeln!(out, "CONFIG_TEST_RANDOM_GENERATOR=n");
    let _ = writeln!(out);

    let _ = writeln!(out, "# 5. Minimal Attack Surface & Network Hardening");
    let _ = writeln!(out, "CONFIG_SHELL=n");
    let _ = writeln!(out, "CONFIG_DEBUG_INFO=n");
    let _ = writeln!(out, "CONFIG_BOOT_BANNER=n");
    let _ = writeln!(out, "CONFIG_CONSOLE={}", if paranoid { "n" } else { "y" });
    let _ = writeln!(out, "CONFIG_NET_TCP_ISN_RFC6528=y");
    let _ = writeln!(out, "CONFIG_WATCHDOG=y");
    let _ = writeln!(out, "CONFIG_WDT_DISABLE_AT_BOOT=n");

    let snippets = collect_playbook_snippets(ctx, &["zephyr", "prj.conf", "zephyr-prj-conf"]);
    if !snippets.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "# 6. Playbook Control-Specific Directives");
        for (step, rem) in snippets {
            let _ = writeln!(out, "# [{}] {}", step.control_id, step.title);
            let _ = writeln!(out, "{}", rem.snippet.trim());
        }
    }

    Ok(EmittedArtifact::new(
        EmitTarget::ZephyrPrjConf,
        "prj.conf",
        Some(String::from("prj.conf")),
        "text/plain",
        out,
    ))
}

/// Target 3: Emits a hardened C99 `lwipopts.h` header enforcing RFC 6528 TCP ISN randomization,
/// strict SYN/fragmentation/mempool caps, and anti-DoS timeouts adapted to SRAM budgets.
pub fn emit_lwip_opts_h(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let sram_constrained = fp.resource_budget.is_sram_constrained(512);
    let (mem_size, pbuf_pool, tcp_pcbs, listen_backlog) = if sram_constrained {
        (16_384u32, 16u32, 6u32, 2u32)
    } else {
        (32_768u32, 32u32, 12u32, 4u32)
    };

    let mut out = String::with_capacity(3072);
    let _ = writeln!(out, "/*");
    let _ = writeln!(
        out,
        " * SHEARWALL Tier 0 lwIP Hardening Header (lwipopts.h)"
    );
    let _ = writeln!(
        out,
        " * Profile: {} | SRAM KiB: {:?} | Snapshot BLAKE3: {}",
        ctx.assessment.profile.slug(),
        fp.resource_budget.sram_kib,
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(
        out,
        " * Controls: RFC 6528 TCP ISN randomization, anti-SYN/fragmentation DoS, strict mempool caps."
    );
    let _ = writeln!(out, " */");
    let _ = writeln!(out, "#ifndef SHEARWALL_LWIPOPTS_H");
    let _ = writeln!(out, "#define SHEARWALL_LWIPOPTS_H");
    let _ = writeln!(out);
    let _ = writeln!(out, "#include <stdint.h>");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* Hardware TRNG and RFC 6528 ISN hooks supplied by platform BSP */"
    );
    let _ = writeln!(out, "extern uint32_t shearwall_hw_trng_u32(void);");
    let _ = writeln!(
        out,
        "extern uint32_t shearwall_tcp_isn_rfc6528(const void *local_ip, uint16_t local_port, const void *remote_ip, uint16_t remote_port);"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "/* 1. TCP ISN & Ephemeral Port Randomization */");
    let _ = writeln!(
        out,
        "#define LWIP_RAND()                        shearwall_hw_trng_u32()"
    );
    let _ = writeln!(
        out,
        "#define LWIP_HOOK_TCP_ISN                  shearwall_tcp_isn_rfc6528"
    );
    let _ = writeln!(out, "#define LWIP_RANDOMIZE_INITIAL_LOCAL_PORTS 1");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 2. Anti-DoS Mempool, SYN & Out-of-Order Segment Caps */"
    );
    let _ = writeln!(out, "#define MEM_ALIGNMENT                      4");
    let _ = writeln!(
        out,
        "#define MEM_SIZE                           {mem_size}U"
    );
    let _ = writeln!(
        out,
        "#define PBUF_POOL_SIZE                     {pbuf_pool}U"
    );
    let _ = writeln!(out, "#define PBUF_POOL_BUFSIZE                  592U");
    let _ = writeln!(
        out,
        "#define MEMP_NUM_TCP_PCB                   {tcp_pcbs}U"
    );
    let _ = writeln!(out, "#define MEMP_NUM_TCP_PCB_LISTEN            2U");
    let _ = writeln!(out, "#define MEMP_NUM_TCP_SEG                   24U");
    let _ = writeln!(out, "#define TCP_MSS                            536U");
    let _ = writeln!(
        out,
        "#define TCP_WND                            (4U * TCP_MSS)"
    );
    let _ = writeln!(
        out,
        "#define TCP_SND_BUF                        (4U * TCP_MSS)"
    );
    let _ = writeln!(out, "#define TCP_LISTEN_BACKLOG                 1");
    let _ = writeln!(
        out,
        "#define TCP_DEFAULT_LISTEN_BACKLOG         {listen_backlog}U"
    );
    let _ = writeln!(out, "#define TCP_SYNMAXRTX                      3U");
    let _ = writeln!(out, "#define TCP_MAXRTX                         6U");
    let _ = writeln!(out, "#define TCP_MSL                            15000UL");
    let _ = writeln!(out, "#define TCP_QUEUE_OOSEQ                    1");
    let _ = writeln!(out, "#define TCP_OOSEQ_MAX_PBUFS                4U");
    let _ = writeln!(
        out,
        "#define TCP_OOSEQ_MAX_BYTES                (4U * TCP_MSS)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 3. Disable IP Fragmentation / Reassembly & Legacy Surface */"
    );
    let _ = writeln!(out, "#define IP_REASSEMBLY                      0");
    let _ = writeln!(out, "#define IP_FRAG                            0");
    let _ = writeln!(out, "#define LWIP_IPV6_REASS                    0");
    let _ = writeln!(out, "#define LWIP_IPV6_FRAG                     0");
    let _ = writeln!(out, "#define IP_OPTIONS_ALLOWED                 0");
    let _ = writeln!(out, "#define IP_FORWARD                         0");
    let _ = writeln!(out, "#define LWIP_ICMP_BROADCAST_DROP           1");
    let _ = writeln!(out, "#define LWIP_AUTOIP                        0");
    let _ = writeln!(out, "#define LWIP_IGMP                          0");
    let _ = writeln!(out, "#define LWIP_RAW                           0");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 4. Socket Timeouts, Keepalive & DNS Query Hardening */"
    );
    let _ = writeln!(out, "#define LWIP_SO_RCVTIMEO                   1");
    let _ = writeln!(out, "#define LWIP_SO_SNDTIMEO                   1");
    let _ = writeln!(out, "#define LWIP_SO_LINGER                     1");
    let _ = writeln!(out, "#define LWIP_TCP_KEEPALIVE                 1");
    let _ = writeln!(
        out,
        "#define LWIP_DNS_SECURE                    (LWIP_DNS_SECURE_RAND_XID | LWIP_DNS_SECURE_NO_MULTIPLE_OUTSTANDING | LWIP_DNS_SECURE_RAND_SRC_PORT)"
    );
    let _ = writeln!(out, "#define LWIP_STATS                         0");
    let _ = writeln!(out, "#define LWIP_DEBUG                         0");
    let _ = writeln!(out);
    let _ = writeln!(out, "#endif /* SHEARWALL_LWIPOPTS_H */");

    Ok(EmittedArtifact::new(
        EmitTarget::LwipOptsH,
        "lwipopts.h",
        Some(String::from("include/lwipopts.h")),
        "text/x-c",
        out,
    ))
}

/// Target 4: Emits a hardened C99 `mbedtls_config.h` enforcing TLS 1.3 AEAD-only cipher suites,
/// explicit removal of SHA-1/MD5/RSA-1024/CBC, constant-time primitives, and SRAM bounds.
pub fn emit_mbedtls_config_h(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let sram_constrained = fp.resource_budget.is_sram_constrained(512);
    let content_len: u32 = if sram_constrained { 4096 } else { 8192 };
    let paranoid = fp.profile.includes(HardeningProfile::L3Paranoid);

    let mut out = String::with_capacity(3072);
    let _ = writeln!(out, "/*");
    let _ = writeln!(
        out,
        " * SHEARWALL Tier 0 mbedTLS Hardening Configuration (mbedtls_config.h)"
    );
    let _ = writeln!(
        out,
        " * Profile: {} | SRAM KiB: {:?} | Snapshot BLAKE3: {}",
        ctx.assessment.profile.slug(),
        fp.resource_budget.sram_kib,
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(
        out,
        " * Policy: TLS 1.3 AEAD-only, ECDSA-P256/X25519, zero SHA-1/RSA-1024/CBC, memory-bounded."
    );
    let _ = writeln!(out, " */");
    let _ = writeln!(out, "#ifndef SHEARWALL_MBEDTLS_CONFIG_H");
    let _ = writeln!(out, "#define SHEARWALL_MBEDTLS_CONFIG_H");
    let _ = writeln!(out);
    let _ = writeln!(out, "/* 1. Protocol Enforcement: TLS 1.3 Only */");
    let _ = writeln!(out, "#define MBEDTLS_SSL_TLS_C");
    let _ = writeln!(out, "#define MBEDTLS_SSL_SRV_C");
    let _ = writeln!(out, "#define MBEDTLS_SSL_CLI_C");
    let _ = writeln!(out, "#define MBEDTLS_SSL_PROTO_TLS1_3");
    let _ = writeln!(
        out,
        "#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED"
    );
    let _ = writeln!(
        out,
        "#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL_ENABLED"
    );
    let _ = writeln!(out, "#define MBEDTLS_SSL_KEEP_PEER_CERTIFICATE");
    if paranoid {
        let _ = writeln!(out, "#undef MBEDTLS_SSL_PROTO_TLS1_2");
    } else {
        let _ = writeln!(
            out,
            "/* TLS 1.2 disabled by default; uncomment only for documented legacy clients */"
        );
        let _ = writeln!(out, "#undef MBEDTLS_SSL_PROTO_TLS1_2");
    }
    let _ = writeln!(out, "#undef MBEDTLS_SSL_PROTO_TLS1_1");
    let _ = writeln!(out, "#undef MBEDTLS_SSL_PROTO_TLS1");
    let _ = writeln!(out, "#undef MBEDTLS_SSL_PROTO_DTLS");
    let _ = writeln!(out, "#undef MBEDTLS_SSL_RENEGOTIATION");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 2. Modern AEAD Ciphers & Elliptic Curves (P-256 / Curve25519) */"
    );
    let _ = writeln!(out, "#define MBEDTLS_PSA_CRYPTO_C");
    let _ = writeln!(out, "#define MBEDTLS_AES_C");
    let _ = writeln!(out, "#define MBEDTLS_GCM_C");
    let _ = writeln!(out, "#define MBEDTLS_CHACHA20_C");
    let _ = writeln!(out, "#define MBEDTLS_POLY1305_C");
    let _ = writeln!(out, "#define MBEDTLS_CHACHAPOLY_C");
    let _ = writeln!(out, "#define MBEDTLS_SHA256_C");
    let _ = writeln!(out, "#define MBEDTLS_SHA384_C");
    let _ = writeln!(out, "#define MBEDTLS_HKDF_C");
    let _ = writeln!(out, "#define MBEDTLS_ECP_C");
    let _ = writeln!(out, "#define MBEDTLS_ECDH_C");
    let _ = writeln!(out, "#define MBEDTLS_ECDSA_C");
    let _ = writeln!(out, "#define MBEDTLS_ECP_DP_SECP256R1_ENABLED");
    let _ = writeln!(out, "#define MBEDTLS_ECP_DP_CURVE25519_ENABLED");
    let _ = writeln!(out, "#define MBEDTLS_X509_CRT_PARSE_C");
    let _ = writeln!(out, "#define MBEDTLS_PK_PARSE_C");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 3. Explicit Disable of Broken / Weak Legacy Primitives */"
    );
    let _ = writeln!(out, "#undef MBEDTLS_SHA1_C");
    let _ = writeln!(out, "#undef MBEDTLS_MD5_C");
    let _ = writeln!(out, "#undef MBEDTLS_DES_C");
    let _ = writeln!(out, "#undef MBEDTLS_ARC4_C");
    let _ = writeln!(out, "#undef MBEDTLS_CIPHER_MODE_CBC");
    let _ = writeln!(out, "#undef MBEDTLS_CIPHER_MODE_CFB");
    let _ = writeln!(out, "#undef MBEDTLS_CIPHER_MODE_OFB");
    let _ = writeln!(out, "#undef MBEDTLS_RSA_C");
    let _ = writeln!(out, "#undef MBEDTLS_PKCS1_V15");
    let _ = writeln!(out, "#undef MBEDTLS_KEY_EXCHANGE_RSA_ENABLED");
    let _ = writeln!(out, "#undef MBEDTLS_SSL_DEBUG_ALL");
    let _ = writeln!(out, "#undef MBEDTLS_DEBUG_C");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 4. Constant-Time Execution, Side-Channel & Entropy Hygiene */"
    );
    let _ = writeln!(out, "#define MBEDTLS_ECDSA_DETERMINISTIC");
    let _ = writeln!(out, "#define MBEDTLS_ECP_NIST_OPTIM");
    let _ = writeln!(out, "#define MBEDTLS_ECP_RESTARTABLE");
    let _ = writeln!(out, "#define MBEDTLS_ENTROPY_C");
    let _ = writeln!(out, "#define MBEDTLS_CTR_DRBG_C");
    let _ = writeln!(out, "#define MBEDTLS_PLATFORM_C");
    let _ = writeln!(out, "#define MBEDTLS_PLATFORM_ZEROIZE_ALT");
    let _ = writeln!(out, "#define MBEDTLS_SSL_VERIFY_REQUIRED");
    let _ = writeln!(out, "#define SHEARWALL_SPKI_PIN_REQUIRED");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 5. Strict Memory & Bignum Bounds (Anti-OOM / Anti-RSA-1024) */"
    );
    let _ = writeln!(
        out,
        "#define MBEDTLS_SSL_IN_CONTENT_LEN         {content_len}U"
    );
    let _ = writeln!(
        out,
        "#define MBEDTLS_SSL_OUT_CONTENT_LEN        {content_len}U"
    );
    let _ = writeln!(out, "#define MBEDTLS_SSL_VARIABLE_BUFFER_LENGTH");
    let _ = writeln!(out, "#define MBEDTLS_MPI_MAX_SIZE               64U");
    let _ = writeln!(out, "#define MBEDTLS_SSL_MAX_FRAGMENT_LENGTH");
    let _ = writeln!(out);
    let _ = writeln!(out, "#endif /* SHEARWALL_MBEDTLS_CONFIG_H */");

    Ok(EmittedArtifact::new(
        EmitTarget::MbedtlsConfigH,
        "mbedtls_config.h",
        Some(String::from("include/mbedtls_config.h")),
        "text/x-c",
        out,
    ))
}

/// Target 5: Emits a standalone C99 `hardening_policy.h` header for embedded MCU HTTP/HTTPS
/// web servers featuring Host-header pinning, CSRF token verification, strict body/header
/// caps, constant-time authentication comparison, and glitch-redundant dual-coded checks.
pub fn emit_mcu_hardening_policy_h(ctx: &EmitContext<'_>) -> Result<EmittedArtifact, EmitError> {
    let fp = &ctx.snapshot.footprint;
    let sram_constrained = fp.resource_budget.is_sram_constrained(512);
    let max_body_bytes: u32 = if sram_constrained { 4096 } else { 16_384 };
    let max_conns: u32 = if sram_constrained { 2 } else { 4 };
    let host_label = c_string_escape(
        fp.provenance
            .product_name
            .as_deref()
            .unwrap_or("device.local"),
    );

    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "/*");
    let _ = writeln!(
        out,
        " * SHEARWALL Tier 0 Embedded Web & Fault-Injection Hardening Policy"
    );
    let _ = writeln!(
        out,
        " * Target: {} | Profile: {} | Snapshot BLAKE3: {}",
        fp.mcu_family.as_deref().unwrap_or("generic-mcu"),
        ctx.assessment.profile.slug(),
        short_digest(&ctx.snapshot.blake3_digest, 16)
    );
    let _ = writeln!(
        out,
        " * Defenses: Host pinning (DNS rebinding), CSRF verification, body/header caps,"
    );
    let _ = writeln!(
        out,
        " *           constant-time auth compare, and voltage/EM glitch-redundant checks."
    );
    let _ = writeln!(out, " */");
    let _ = writeln!(out, "#ifndef SHEARWALL_HARDENING_POLICY_H");
    let _ = writeln!(out, "#define SHEARWALL_HARDENING_POLICY_H");
    let _ = writeln!(out);
    let _ = writeln!(out, "#include <stdbool.h>");
    let _ = writeln!(out, "#include <stddef.h>");
    let _ = writeln!(out, "#include <stdint.h>");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 1. Embedded HTTP Request & Session Resource Caps (Canonical HTTPD_* + SHEARWALL_HTTP_* Aliases) */"
    );
    let _ = writeln!(out, "#define HTTPD_ENABLE_PLAINTEXT_HTTP        0");
    let _ = writeln!(out, "#define HTTPD_USE_HTTPS_ONLY               1");
    let _ = writeln!(out, "#define HTTPD_STRICT_HOST_CHECK            1");
    let _ = writeln!(out, "#define HTTPD_STRICT_CONTENT_LENGTH        1");
    let _ = writeln!(out, "#define HTTPD_CONST_TIME_AUTH              1");
    let _ = writeln!(out, "#define HTTPD_AUTH_LOCKOUT_MAX_ATTEMPTS    5U");
    let _ = writeln!(out, "#define HTTPD_CSRF_TOKEN_REQUIRED          1");
    let _ = writeln!(out, "#define HTTPD_MAX_URI_LEN                  128U");
    let _ = writeln!(out, "#define HTTPD_MAX_HEADER_BYTES             1024U");
    let _ = writeln!(out, "#define HTTPD_MAX_HEADERS                  12U");
    let _ = writeln!(
        out,
        "#define HTTPD_MAX_BODY_BYTES               {max_body_bytes}U"
    );
    let _ = writeln!(out, "#define HTTPD_CAPTIVE_PORTAL_TIMEOUT_S     300U");
    let _ = writeln!(out, "#define SW_FI_REDUNDANT_CHECKS             1");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "#define SHEARWALL_HTTP_MAX_URI_LEN         HTTPD_MAX_URI_LEN"
    );
    let _ = writeln!(
        out,
        "#define SHEARWALL_HTTP_MAX_HEADER_BYTES    HTTPD_MAX_HEADER_BYTES"
    );
    let _ = writeln!(
        out,
        "#define SHEARWALL_HTTP_MAX_HEADERS         HTTPD_MAX_HEADERS"
    );
    let _ = writeln!(
        out,
        "#define SHEARWALL_HTTP_MAX_BODY_BYTES      HTTPD_MAX_BODY_BYTES"
    );
    let _ = writeln!(out, "#define SHEARWALL_HTTP_REQUEST_TIMEOUT_MS  5000U");
    let _ = writeln!(
        out,
        "#define SHEARWALL_HTTP_MAX_CONCURRENT      {max_conns}U"
    );
    let _ = writeln!(out, "#define SHEARWALL_HTTP_AUTH_MAX_FAILURES   5U");
    let _ = writeln!(out, "#define SHEARWALL_HTTP_AUTH_LOCKOUT_MS     300000U");
    let _ = writeln!(out, "#define SHEARWALL_CSRF_TOKEN_BYTES         32U");
    let _ = writeln!(
        out,
        "#define SHEARWALL_CSRF_HEADER_NAME         \"X-Shearwall-CSRF\""
    );
    let _ = writeln!(
        out,
        "#define SHEARWALL_ALLOWED_HOST_PRIMARY     \"{host_label}\""
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 2. Mandatory Browser & Embedded Client Security Headers */"
    );
    let _ = writeln!(
        out,
        "#define SHEARWALL_SECURITY_HEADERS \\\n    \"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\\r\\n\" \\\n    \"X-Content-Type-Options: nosniff\\r\\n\" \\\n    \"X-Frame-Options: DENY\\r\\n\" \\\n    \"Cache-Control: no-store\\r\\n\" \\\n    \"Referrer-Policy: no-referrer\\r\\n\""
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 3. Fault-Injection / Glitch-Redundant Dual-Coded Security Booleans (Hamming = 32) */"
    );
    let _ = writeln!(
        out,
        "#define SHEARWALL_HARDENED_TRUE            0xA55A3CC3UL"
    );
    let _ = writeln!(
        out,
        "#define SHEARWALL_HARDENED_FALSE           0x5AA5C33CUL"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* Platform fail-closed trap invoked on detected glitch or FI anomaly */"
    );
    let _ = writeln!(out, "extern void shearwall_glitch_trap(void);");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "#define SHEARWALL_GLITCH_CHECK_TRUE(val_expr, fail_stmt) do {{ \\\n    volatile uint32_t _sw_v1 = (uint32_t)(val_expr); \\\n    volatile uint32_t _sw_v2 = (uint32_t)(val_expr); \\\n    if ((_sw_v1 != SHEARWALL_HARDENED_TRUE) || (_sw_v2 != SHEARWALL_HARDENED_TRUE) || (_sw_v1 != _sw_v2)) {{ \\\n        shearwall_glitch_trap(); \\\n        fail_stmt; \\\n    }} \\\n}} while (0)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 4. Constant-Time Memory Comparison (Zero Early-Exit Timing Leak) */"
    );
    let _ = writeln!(
        out,
        "static inline uint32_t shearwall_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {{"
    );
    let _ = writeln!(out, "    if ((a == NULL) || (b == NULL) || (len == 0U)) {{");
    let _ = writeln!(out, "        return SHEARWALL_HARDENED_FALSE;");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    volatile uint8_t diff = 0U;");
    let _ = writeln!(out, "    for (size_t i = 0U; i < len; ++i) {{");
    let _ = writeln!(out, "        diff |= (uint8_t)(a[i] ^ b[i]);");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(
        out,
        "    return (diff == 0U) ? SHEARWALL_HARDENED_TRUE : SHEARWALL_HARDENED_FALSE;"
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 5. DNS Rebinding Defense: Strict Host-Header Pinning */"
    );
    let _ = writeln!(
        out,
        "static inline uint32_t shearwall_verify_host_header(const char *host, size_t host_len, const char *expected, size_t expected_len) {{"
    );
    let _ = writeln!(
        out,
        "    if ((host == NULL) || (expected == NULL) || (host_len == 0U) || (host_len != expected_len)) {{"
    );
    let _ = writeln!(out, "        return SHEARWALL_HARDENED_FALSE;");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(
        out,
        "    return shearwall_ct_memeq((const uint8_t *)host, (const uint8_t *)expected, expected_len);"
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* 6. CSRF Token Verification (Constant-Time, Length-Pinned) */"
    );
    let _ = writeln!(
        out,
        "static inline uint32_t shearwall_verify_csrf_token(const uint8_t *expected, const uint8_t *provided, size_t len) {{"
    );
    let _ = writeln!(out, "    if (len != SHEARWALL_CSRF_TOKEN_BYTES) {{");
    let _ = writeln!(out, "        return SHEARWALL_HARDENED_FALSE;");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(
        out,
        "    return shearwall_ct_memeq(expected, provided, len);"
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "/* 7. Strict Request Content-Length Guard */");
    let _ = writeln!(
        out,
        "static inline bool shearwall_body_within_cap(size_t content_length) {{"
    );
    let _ = writeln!(
        out,
        "    return content_length <= SHEARWALL_HTTP_MAX_BODY_BYTES;"
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#endif /* SHEARWALL_HARDENING_POLICY_H */");

    Ok(EmittedArtifact::new(
        EmitTarget::McuHardeningPolicyH,
        "hardening_policy.h",
        Some(String::from("include/hardening_policy.h")),
        "text/x-c",
        out,
    ))
}
