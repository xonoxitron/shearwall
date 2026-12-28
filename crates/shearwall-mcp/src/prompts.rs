//! MCP `2025-11-25` / `2025-06-18` built-in autonomous hardening workflow prompts across Tiers `T0..T5`.

use serde_json::{json, Value};

/// Returns all 5 canonical agent prompt definitions for `prompts/list`.
#[must_use]
pub fn list_prompts() -> Value {
    json!({
        "prompts": [
            {
                "name": "harden-mcu-wifi",
                "description": "End-to-end Tier 0 bare-metal MCU Wi-Fi web server hardening workflow (ESP32-S3/C6, STM32U5, FreeRTOS/Zephyr, lwIP, mbedTLS, EU CRA Annex I & EN 18031) honoring SRAM/Flash budgets and irreversible eFuse human quorum gates.",
                "arguments": [
                    {
                        "name": "target_dir",
                        "description": "Optional offline firmware directory containing sdkconfig, prj.conf, lwipopts.h, mbedtls_config.h, or ELF binaries.",
                        "required": false
                    },
                    {
                        "name": "sram_kib",
                        "description": "Optional target SRAM budget in KiB (default: 512).",
                        "required": false
                    },
                    {
                        "name": "regulations",
                        "description": "Comma-separated regulatory scope (default: eu-cra,en-18031,etsi-en-303-645,psa-certified).",
                        "required": false
                    }
                ]
            },
            {
                "name": "harden-linux-server",
                "description": "Production Tier 2 Linux server hardening loop (KSPP sysctls, OpenSSH PQ/anti-lockout canary, nftables default-drop, systemd sandboxing, CIS/STIG/NIS2/ISO 27001) with dry-run diffs and zero-regression verification.",
                "arguments": [
                    {
                        "name": "target_dir",
                        "description": "Optional offline server configuration directory (omitted to probe live host read-only).",
                        "required": false
                    },
                    {
                        "name": "regulations",
                        "description": "Comma-separated regulatory scope (default: nis2,iso27001,cis,disa-stig,kspp).",
                        "required": false
                    }
                ]
            },
            {
                "name": "harden-k8s-cluster",
                "description": "Tier 3 Kubernetes + Cilium eBPF + containerd hardening workflow preserving pod routing (ip_forward=1) and Bulkhead/Cilium CAP_BPF while enforcing PSS Restricted, Cilium NetworkPolicies, and cloud IMDSv2.",
                "arguments": [
                    {
                        "name": "target_dir",
                        "description": "Optional offline Kubernetes/Dockerfile/Terraform manifest directory.",
                        "required": false
                    },
                    {
                        "name": "regulations",
                        "description": "Comma-separated regulatory scope (default: nis2,cis,soc2,nsa-cisa,nist-800-190).",
                        "required": false
                    }
                ]
            },
            {
                "name": "harden-ai-mcp-host",
                "description": "Tier 4 autonomous AI-agent, local LLM (Ollama/vLLM/ASMIE), and MCP server host hardening workflow combining Landlock ABI v6, seccomp, IMDS/egress sinkholes, CAPLOCK FIDES policies, and OWASP LLM/Agentic coverage.",
                "arguments": [
                    {
                        "name": "target_dir",
                        "description": "Optional offline AI/MCP host configuration directory.",
                        "required": false
                    },
                    {
                        "name": "regulations",
                        "description": "Comma-separated regulatory scope (default: eu-ai-act,nist-ai-rmf,owasp-llm,owasp-agentic,nis2).",
                        "required": false
                    }
                ]
            },
            {
                "name": "harden-frontier-gpu-farm",
                "description": "Tier 5 frontier AI GPU supercluster (H100/B200, Slurm, InfiniBand/RoCEv2, OpenBMC/Redfish, TDX/SEV-SNP/NVIDIA CC, RAND SL4-SL5) hardening workflow preserving GPUDirect RDMA via BlueField-3 MACsec & IB PKeys.",
                "arguments": [
                    {
                        "name": "target_dir",
                        "description": "Optional offline HPC/BMC configuration directory (slurm.conf, opensm.conf, redfish_bmc.json).",
                        "required": false
                    },
                    {
                        "name": "regulations",
                        "description": "Comma-separated regulatory scope (default: rand-sl,eu-ai-act,fedramp,spdm-ccc,nis2).",
                        "required": false
                    }
                ]
            }
        ]
    })
}

/// Resolves a prompt by name and arguments into an MCP `prompts/get` message payload.
pub fn get_prompt(name: &str, args: &Value) -> Result<Value, String> {
    let get_arg = |key: &str, default: &str| -> String {
        args.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
            .to_string()
    };

    match name.trim() {
        "harden-mcu-wifi" | "harden-esp32-wifi-server" => {
            let target_dir = get_arg("target_dir", "");
            let sram_kib = get_arg("sram_kib", "512");
            let regs = get_arg(
                "regulations",
                "eu-cra,en-18031,etsi-en-303-645,psa-certified",
            );
            let source_step = if target_dir.is_empty() {
                String::from("Use built-in profile `t0_esp32s3_wifi_web` (or pass `target_dir` to `probe_snapshot`)")
            } else {
                format!("Call `probe_snapshot` with `mode=\"offline\"` and `target_dir=\"{target_dir}\"`")
            };
            let text = format!(
                "Execute the SHEARWALL Tier 0 Bare-Metal MCU Wi-Fi Web Server hardening loop:\n\
                 1. Baseline Capture: {source_step} to obtain a sealed `shearwall.snapshot/v1`.\n\
                 2. Regulatory Oracle: Call `evaluate_regulatory_coverage` scoped to `{regs}` to classify Covered, PartiallyCovered, Uncovered, and NotApplicable regulations and inspect missing clauses.\n\
                 3. Budget & Conflict Simulation: Call `simulate_conflict` with `tier=\"t0\"`, `sram_kib={sram_kib}`, `workloads=[\"mcu_wifi_web_server\",\"lwip\",\"mbed_tls\",\"free_rtos\"]` to verify SRAM-bounded TLS 1.3 and irreversible eFuse `RequiresHumanQuorum` gates.\n\
                 4. Prioritized Queue: Call `next_hardening_actions` to inspect the ranked remediation queue; never execute irreversible eFuse/JTAG lock controls without explicit human `IntentSeal/v1` approval.\n\
                 5. Artifact Synthesis: Call `export_artifact` for `esp-sdkconfig`, `lwip-opts-h`, `mbedtls-config-h`, `mcu-hardening-policy-h`, `suite-policies`, and `dossier-html`.\n\
                 6. Verification: Re-probe after applying firmware changes, call `diff_snapshots` to prove score improvement with zero regressions, and verify the exported `evidence-bundle-json` using `verify_evidence`."
            );
            Ok(prompt_result(
                "Tier 0 Bare-Metal MCU Wi-Fi Web Server Hardening Loop",
                text,
            ))
        }
        "harden-linux-server" | "continuous-posture-loop" => {
            let target_dir = get_arg("target_dir", "");
            let regs = get_arg("regulations", "nis2,iso27001,cis,disa-stig,kspp");
            let source_step = if target_dir.is_empty() {
                String::from("Call `probe_snapshot` with `mode=\"live\"` (strictly read-only, privacy-redacted)")
            } else {
                format!("Call `probe_snapshot` with `mode=\"offline\"` and `target_dir=\"{target_dir}\"")
            };
            let text = format!(
                "Execute the SHEARWALL Tier 2 Production Linux Server hardening loop:\n\
                 1. Baseline Capture: {source_step}.\n\
                 2. Posture & Compliance: Call `assess_snapshot` and `evaluate_regulatory_coverage` with `regulation=\"{regs}\"`.\n\
                 3. Action Queue & Anti-Lockout: Call `next_hardening_actions` and `plan_dry_run` to review exact unified diffs and verify SSH anti-lockout canary guards (`PRE-SSH-001`) before any live modification.\n\
                 4. Artifact Export: Call `export_artifact` for `sysctl-conf`, `sshd-config`, `systemd-drop-in`, `nftables-rules`, `ansible-playbook`, `sarif-210`, and `oscal-112`.\n\
                 5. Proof of Progress: Re-probe after operator-approved changes, call `diff_snapshots` to verify zero regressions, and run `verify_evidence` on `evidence-bundle-json`."
            );
            Ok(prompt_result(
                "Tier 2 Linux Server Continuous Hardening Loop",
                text,
            ))
        }
        "harden-k8s-cluster" | "harden-k8s-cilium-node" => {
            let target_dir = get_arg("target_dir", "");
            let regs = get_arg("regulations", "nis2,cis,soc2,nsa-cisa,nist-800-190");
            let source_step = if target_dir.is_empty() {
                String::from("Use built-in profile `t3_k8s_production_cluster`")
            } else {
                format!("Call `probe_snapshot` with `mode=\"offline\"` and `target_dir=\"{target_dir}\"")
            };
            let text = format!(
                "Execute the SHEARWALL Tier 3 Kubernetes + Cilium eBPF Cluster hardening loop:\n\
                 1. Baseline: {source_step}.\n\
                 2. Conflict-Aware Synthesis: Call `synthesize_playbook` and `simulate_conflict` with `workloads=[\"kubernetes\",\"cilium_ebpf\",\"containerd\",\"bulkhead_ebpf_agent\"]` to confirm `ip_forward=1` and scoped `CAP_BPF` preservation with auto-promoted `nftables` forward-drop and Cilium NetworkPolicies.\n\
                 3. Compliance Audit: Call `evaluate_regulatory_coverage` for `{regs}`.\n\
                 4. Native Exports: Call `export_artifact` for `kubernetes-manifest`, `dockerfile-diff`, `terraform-hcl`, `sysctl-conf`, `suite-policies`, and `dashboard-html`.\n\
                 5. Continuous Drift Verification: Re-probe and run `diff_snapshots` + `verify_evidence`."
            );
            Ok(prompt_result(
                "Tier 3 Kubernetes & Cilium eBPF Hardening Loop",
                text,
            ))
        }
        "harden-ai-mcp-host" => {
            let target_dir = get_arg("target_dir", "");
            let regs = get_arg(
                "regulations",
                "eu-ai-act,nist-ai-rmf,owasp-llm,owasp-agentic,nis2",
            );
            let source_step = if target_dir.is_empty() {
                String::from("Use built-in profile `t4_ai_agent_mcp_host`")
            } else {
                format!("Call `probe_snapshot` with `mode=\"offline\"` and `target_dir=\"{target_dir}\"")
            };
            let text = format!(
                "Execute the SHEARWALL Tier 4 Autonomous AI-Agent, Local LLM & MCP Host hardening loop:\n\
                 1. Baseline: {source_step}.\n\
                 2. JIT/LLM Conflict Reconciliation: Call `simulate_conflict` with `tier=\"t4\"`, `workloads=[\"ollama_llm\",\"asmie_inference_host\",\"mcp_server\",\"bulkhead_ebpf_agent\",\"caplock_l7_proxy\"]` to exempt JIT/LLM units from strict W^X MDWE while auto-promoting Landlock ABI v6, seccomp, and IMDS/egress sinkholes.\n\
                 3. Regulatory Matrix: Call `evaluate_regulatory_coverage` scoped to `{regs}`.\n\
                 4. Policy & Agent Kit Export: Call `export_artifact` for `systemd-drop-in`, `nftables-rules`, `suite-policies`, `agent-report-json`, `agents-md`, and `skill-md`.\n\
                 5. Verification: Run `diff_snapshots` after applying policies and independently check `evidence-bundle-json` with `verify_evidence`."
            );
            Ok(prompt_result(
                "Tier 4 AI-Agent, LLM & MCP Host Hardening Loop",
                text,
            ))
        }
        "harden-frontier-gpu-farm" | "harden-sl4-gpu-cluster" => {
            let target_dir = get_arg("target_dir", "");
            let regs = get_arg("regulations", "rand-sl,eu-ai-act,fedramp,spdm-ccc,nis2");
            let source_step = if target_dir.is_empty() {
                String::from("Use built-in profile `t5_frontier_gpu_supercluster`")
            } else {
                format!("Call `probe_snapshot` with `mode=\"offline\"` and `target_dir=\"{target_dir}\"")
            };
            let text = format!(
                "Execute the SHEARWALL Tier 5 Frontier AI GPU Supercluster (RAND SL4-SL5) hardening loop:\n\
                 1. Baseline: {source_step}.\n\
                 2. RDMA & Weight-Vault Conflict Reconciliation: Call `simulate_conflict` with `tier=\"t5\"`, `profile=\"l4-airgapped\"`, `preserve_rdma_p2p=true`, `workloads=[\"nvidia_gpu_cluster\",\"gpudirect_rdma\",\"infini_band_rdma\",\"roce_v2\",\"slurm_hpc\",\"open_bmc_redfish\",\"model_weight_vault\"]` to preserve GPUDirect RDMA via BlueField-3 HW MACsec and InfiniBand PKey isolation while keeping SL5 vault locks behind `RequiresHumanQuorum` (`IntentSeal/v1`).\n\
                 3. Regulatory Matrix: Call `evaluate_regulatory_coverage` scoped to `{regs}`.\n\
                 4. Native HPC/BMC Exports: Call `export_artifact` for `redfish-slurm-conf`, `sysctl-conf`, `dossier-html`, `rtm-csv`, and `evidence-bundle-json`.\n\
                 5. Independent Verification: Confirm bit-exact Merkle & verdict integrity via `verify_evidence`."
            );
            Ok(prompt_result(
                "Tier 5 Frontier AI GPU Supercluster Hardening Loop",
                text,
            ))
        }
        other => Err(format!("unknown prompt name: '{other}'")),
    }
}

fn prompt_result(description: &str, text: String) -> Value {
    json!({
        "description": description,
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text
                }
            }
        ]
    })
}
