use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use kb_agent::adaptation::{AdaptationStore, VaultAdaptationState, vault_adaptation_fingerprint};
use kb_agent::config::{AgentAdaptationConfig, AgentConfig, VaultMount, load_config, save_config};
use kb_agent::local_index::{DEFAULT_EMBEDDINGS_MIN_COSINE, LocalVaultIndex, SearchFilters};
use kb_agent::mcp::{vault_search_json_payload, vault_status_json_payload};
use kb_sync::protocol::HeartbeatRequest;
use kb_sync::tunnel::{TunnelFrontmatterFilter, TunnelRequest, TunnelScope};
use serde_json::{Value, json};

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "kb_rag_vault_test_{label}_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct ChildGuard(Child);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(child)
    }

    fn as_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_note(root: &Path, rel: &str, body: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create note parent dir");
    }
    std::fs::write(&full, body).expect("write note");
}

fn build_personal_kb_fixture(base: &Path) -> PathBuf {
    let vault = base.join("vault");
    std::fs::create_dir_all(vault.join(".obsidian")).expect("create .obsidian");

    // 1. Kubernetes note (never uses acronym "K8S")
    write_note(
        &vault,
        "infra/cluster_ingress.md",
        "---\ntitle: Cluster Ingress Guide\npublished_at: 2024-03-01\ntags:\n  - infra\n---\n# Cluster Ingress Guide\n\nProduction kubernetes ingress controller enforces TLS 1.3 and strict rate limits.\n",
    );

    // 2. Japan tax-free investment note (uses compound identifier `jp_tax_exempt_quota`, never `NISA`)
    write_note(
        &vault,
        "finance/retirement_accounts.md",
        "---\ntitle: Tax-Advantaged Accounts\npublished_at: 2024-02-15\ntags:\n  - finance\n---\n# Tax-Advantaged Accounts\n\nThe jp_tax_exempt_quota annual contribution limit is 3.6 million JPY across growth and tsumitate buckets.\n",
    );

    // 2b. Decoy ingress note (mentions `ingress` repeatedly, not `kubernetes`, so unexpanded `K8S ingress` misses the k8s note at rank #1)
    write_note(
        &vault,
        "infra/office_ingress_badge.md",
        "---\ntitle: Office Ingress Badge Policy\npublished_at: 2024-03-02\ntags:\n  - infra\n---\n# Office Ingress Badge Policy\n\nPhysical building ingress badge rules for lobby ingress doors and visitor ingress logs.\n",
    );

    // 2c. Decoy policy note (mentions `policy` repeatedly, not `Closed Route`, so unexpanded `CR policy` misses failover at rank #1)
    write_note(
        &vault,
        "ops/travel_policy.md",
        "---\ntitle: Travel Policy Handbook\npublished_at: 2024-04-11\ntags:\n  - ops\n---\n# Travel Policy Handbook\n\nExpense policy and reimbursement policy guidelines for team travel policy reviews.\n",
    );

    // 3. Closed Route failover note (never uses acronym "CR")
    write_note(
        &vault,
        "ops/network_failover.md",
        "---\ntitle: Network Failover Protocol\npublished_at: 2024-04-10\ntags:\n  - ops\n---\n# Network Failover Protocol\n\nUnder the Closed Route policy, standby edge nodes reject unauthenticated peer handshakes.\n",
    );

    // 4. Atomic identifier CR-019 (must NOT be hijacked by `CR -> closed route`)
    write_note(
        &vault,
        "ops/cr_019_incident.md",
        "---\ntitle: Incident CR-019 Postmortem\npublished_at: 2024-05-01\ntags:\n  - ops\n---\n# Incident CR-019 Postmortem\n\nRoot cause of CR-019 was a misconfigured DNS TTL during blue-green failover.\n",
    );

    // 5. CJK compensation note (uses formal `年度绩效奖金`, never colloquial `年终奖`)
    write_note(
        &vault,
        "hr/compensation_guide.md",
        "---\ntitle: 薪酬激励说明\npublished_at: 2024-01-20\ntags:\n  - hr\n---\n# 薪酬激励说明\n\n年度绩效奖金于次年三月发放，并与季度目标达成率挂钩。\n",
    );

    // 6 & 7. Two equally matching notes for local citation-hub pinning tie-break test
    write_note(
        &vault,
        "architecture/platform_hub.md",
        "---\ntitle: Service Mesh Telemetry\npublished_at: 2024-04-01\ntags:\n  - platform\n---\n# Service Mesh Telemetry\n\nCanonical architecture for service mesh telemetry pipelines and alerting.\n",
    );
    write_note(
        &vault,
        "architecture/a_scratch_telemetry.md",
        "---\ntitle: Service Mesh Telemetry\npublished_at: 2024-04-01\ntags:\n  - platform\n---\n# Service Mesh Telemetry\n\nCanonical architecture for service mesh telemetry pipelines and alerting.\n",
    );

    // 8 & 9. Distractor notes verifying compound subpart non-flooding ("tax"/"exempt") and boundary safety ("crash")
    write_note(
        &vault,
        "general/new_laptop.md",
        "---\ntitle: Corporate Tax Filing Checklist\npublished_at: 2024-06-01\n---\n# Corporate Tax Filing Checklist\n\nChecklist for filing quarterly tax paperwork in JP.\n",
    );
    write_note(
        &vault,
        "notes/crash_report.md",
        "---\ntitle: Browser Crash Report\npublished_at: 2024-06-02\n---\n# Browser Crash Report\n\nInvestigating a tab crash during WebGL shader compilation.\n",
    );

    vault
}

fn snapshot_vault_hashes(vault: &Path) -> BTreeMap<PathBuf, String> {
    let mut out = BTreeMap::new();
    for entry in walkdir::WalkDir::new(vault)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
    {
        let rel = entry.path().strip_prefix(vault).unwrap().to_path_buf();
        let bytes = std::fs::read(entry.path()).expect("read vault file");
        let hash = blake3::hash(&bytes).to_hex().to_string();
        out.insert(rel, hash);
    }
    out
}

#[test]
fn personal_kb_acronym_fixture_measures_positive_recall_lift_and_exact_determinism() {
    let tmp = TempDirGuard::new("recall_lift");
    let vault = build_personal_kb_fixture(tmp.path());
    let mut index = LocalVaultIndex::load(&vault, false).expect("load vault");

    // 5-query personal-KB suite: 4 acronym/alias queries + 1 hub-ranking query
    let acronym_cases = [
        ("K8S ingress", "infra/cluster_ingress.md", "kubernetes"),
        ("NISA", "finance/retirement_accounts.md", "jp_tax_exempt_quota"),
        ("CR policy", "ops/network_failover.md", "Closed Route"),
        ("年終獎", "hr/compensation_guide.md", "年度绩效奖金"),
    ];

    // 1. Baseline (local adaptation disabled by default)
    let mut baseline_hits_at_1 = 0usize;
    for (query, expected_path, _) in &acronym_cases {
        let out = index.mcp_search(query, None, None, Some(5)).expect("baseline search");
        if out.hits.first().is_some_and(|h| h.file_path == *expected_path) {
            baseline_hits_at_1 += 1;
        }
    }
    // Without hub pin, lexicographical tie-breaker ranks `a_scratch_telemetry.md` above `platform_hub.md`.
    let baseline_hub = index
        .mcp_search("service mesh telemetry", None, None, Some(5))
        .expect("baseline hub search");
    assert_eq!(baseline_hub.hits[0].file_path, "architecture/a_scratch_telemetry.md");
    assert_eq!(
        baseline_hits_at_1, 0,
        "expected 0/4 baseline recall@1 on unexpanded vault-local acronyms, got {baseline_hits_at_1}/4"
    );

    // 2. Enable opt-in local adaptation with vault-local glossary + confirmed hub pin
    let mut state = VaultAdaptationState::new(index.adaptation_fingerprint());
    state.enabled = true;
    state
        .add_glossary_expansions("K8S", &["kubernetes".to_owned()])
        .expect("add K8S");
    state
        .add_glossary_expansions("NISA", &["jp_tax_exempt_quota".to_owned()])
        .expect("add NISA");
    state
        .add_glossary_expansions("CR", &["closed route".to_owned()])
        .expect("add CR");
    state
        .add_glossary_expansions("年终奖", &["年度绩效奖金".to_owned()])
        .expect("add CJK synonym");
    state
        .pin_hub_note("architecture/platform_hub.md", Some(1.0), Some(10), None)
        .expect("pin platform hub");
    index.set_adaptation(Some(state.clone()));

    let mut adapted_hits_at_1 = 0usize;
    for (query, expected_path, expected_snippet_term) in &acronym_cases {
        let run1 = index.mcp_search(query, None, None, Some(5)).expect("adapted search 1");
        let run2 = index.mcp_search(query, None, None, Some(5)).expect("adapted search 2");
        assert_eq!(
            serde_json::to_value(&run1).unwrap(),
            serde_json::to_value(&run2).unwrap(),
            "adapted search must be strictly deterministic across runs for query '{query}'"
        );
        let top = run1
            .hits
            .first()
            .unwrap_or_else(|| panic!("expected top hit for adapted query '{query}'"));
        assert_eq!(top.file_path, *expected_path, "top hit mismatch for '{query}'");
        assert!(
            top.snippet
                .to_lowercase()
                .contains(&expected_snippet_term.to_lowercase()),
            "snippet for '{query}' should highlight expanded term '{expected_snippet_term}', got: {}",
            top.snippet
        );
        adapted_hits_at_1 += 1;
    }

    assert!(
        adapted_hits_at_1 > baseline_hits_at_1,
        "expected strict positive recall lift: adapted={adapted_hits_at_1} vs baseline={baseline_hits_at_1}"
    );
    assert_eq!(adapted_hits_at_1, acronym_cases.len());

    // Compound subpart non-flooding: `NISA -> jp_new_nisa` must NOT recall `general/new_laptop.md`.
    let nisa_out = index.mcp_search("NISA", None, None, Some(10)).expect("NISA search");
    assert!(
        !nisa_out.hits.iter().any(|h| h.file_path == "general/new_laptop.md"),
        "compound subpart 'new' must not leak unrelated notes: {:?}",
        nisa_out.hits
    );

    // Atomic identifier precision: `CR-019` must still rank `ops/cr_019_incident.md` #1 without `closed route` bleed.
    let cr019_out = index.mcp_search("CR-019", None, None, Some(5)).expect("CR-019 search");
    assert_eq!(cr019_out.hits[0].file_path, "ops/cr_019_incident.md");

    // Hub pin deterministically promotes `architecture/platform_hub.md` to rank #1.
    let adapted_hub = index
        .mcp_search("service mesh telemetry", None, None, Some(5))
        .expect("adapted hub search");
    assert_eq!(adapted_hub.hits[0].file_path, "architecture/platform_hub.md");
    assert!(adapted_hub.hits[0].score > adapted_hub.hits[1].score);

    // 3. Disabling immediately restores exact baseline rankings and scores.
    state.enabled = false;
    index.set_adaptation(Some(state));
    let disabled_hub = index
        .mcp_search("service mesh telemetry", None, None, Some(5))
        .expect("disabled hub search");
    assert_eq!(
        serde_json::to_value(&disabled_hub).unwrap(),
        serde_json::to_value(&baseline_hub).unwrap(),
        "disabled adaptation must match baseline bit-for-bit"
    );
}

#[test]
fn local_adaptation_enforces_strict_pit_as_of_frontmatter_and_scope_non_leakage() {
    let tmp = TempDirGuard::new("pit_invariance");
    let vault = tmp.path().join("vault");
    std::fs::create_dir_all(vault.join(".obsidian")).expect("create .obsidian");

    // In-window 2024 note matching `kubernetes`
    write_note(
        &vault,
        "research/k8s_2024.md",
        "---\ntitle: K8s 2024 Architecture\nsector: semiconductors\npublished_at: 2024-03-10\ntags:\n  - equity\n---\n# K8s 2024 Architecture\n\nBaseline kubernetes scheduler latency analysis.\n",
    );
    // Future 2025 note (excluded under as_of=2024-12-31) — will be pinned with max hub weight!
    write_note(
        &vault,
        "research/hub_2025.md",
        "---\ntitle: K8s 2025 Master Hub\nsector: semiconductors\npublished_at: 2025-06-01\ntags:\n  - equity\n---\n# K8s 2025 Master Hub\n\nFuture kubernetes scheduler latency architecture.\n",
    );
    // Undated note (excluded under strict_as_of=true) — will be pinned with max hub weight!
    write_note(
        &vault,
        "research/hub_undated.md",
        "---\ntitle: Undated K8s Hub\nsector: semiconductors\ntags:\n  - equity\n---\n# Undated K8s Hub\n\nUndated kubernetes scheduler latency architecture.\n",
    );
    // Different frontmatter sector / tag / prefix — will be pinned with max hub weight!
    write_note(
        &vault,
        "finance/biotech_hub.md",
        "---\ntitle: Biotech Hub\nsector: biotech\npublished_at: 2024-02-01\ntags:\n  - healthcare\n---\n# Biotech Hub\n\nBiotech kubernetes cluster telemetry.\n",
    );
    // Excluded by --exclude-glob 'archive/**' — will be pinned with max hub weight!
    write_note(
        &vault,
        "archive/old_hub.md",
        "---\ntitle: Archived Hub\nsector: semiconductors\npublished_at: 2024-01-01\ntags:\n  - equity\n---\n# Archived Hub\n\nArchived kubernetes cluster notes.\n",
    );
    // Unrelated pinned hub note (must never be injected into non-matching queries — Honest Abstention!)
    write_note(
        &vault,
        "research/unrelated_hub.md",
        "---\ntitle: Coffee Brewing Guide\nsector: semiconductors\npublished_at: 2024-01-05\ntags:\n  - equity\n---\n# Coffee Brewing Guide\n\nPour-over water temperature and grind size.\n",
    );

    let mounts = vec![VaultMount {
        name: String::new(),
        path: vault.clone(),
    }];
    let mut index = LocalVaultIndex::load_mounts_with_options(
        &mounts,
        false,
        kb_agent::config::IngestMode::Quarantine,
        None,
        vec!["archive/**".to_owned()],
    )
    .expect("load index with exclude-glob");

    // Clean state with only glossary (no excluded hubs pinned)
    let mut clean_state = VaultAdaptationState::new(index.adaptation_fingerprint());
    clean_state.enabled = true;
    clean_state
        .add_glossary_expansions("K8S", &["kubernetes".to_owned()])
        .expect("add K8S");
    index.set_adaptation(Some(clean_state.clone()));

    let fm_filters = [TunnelFrontmatterFilter {
        key: "sector".to_owned(),
        op: "eq".to_owned(),
        value: Some(Value::String("semiconductors".to_owned())),
    }];
    let strict_filters = SearchFilters {
        frontmatter: &fm_filters,
        as_of: Some("2024-12-31"),
        as_of_field: None,
        strict_as_of: true,
    };

    let clean_out = index
        .mcp_search_with_filters(
            "K8S",
            Some("research"),
            Some("equity"),
            Some(10),
            strict_filters,
            None,
            DEFAULT_EMBEDDINGS_MIN_COSINE,
        )
        .expect("clean PIT search");
    assert_eq!(clean_out.hits.len(), 1);
    assert_eq!(clean_out.hits[0].file_path, "research/k8s_2024.md");

    // Now pin EVERY excluded note (future, undated, other sector/prefix, archive, unrelated) with max weight & citations
    let mut polluted_state = clean_state;
    for path in [
        "research/hub_2025.md",
        "research/hub_undated.md",
        "finance/biotech_hub.md",
        "archive/old_hub.md",
        "research/unrelated_hub.md",
    ] {
        polluted_state
            .pin_hub_note(path, Some(1.0), Some(100), None)
            .expect("pin excluded hub");
    }
    index.set_adaptation(Some(polluted_state));

    let filtered_out = index
        .mcp_search_with_filters(
            "K8S",
            Some("research"),
            Some("equity"),
            Some(10),
            strict_filters,
            None,
            DEFAULT_EMBEDDINGS_MIN_COSINE,
        )
        .expect("filtered PIT search");
    assert_eq!(
        serde_json::to_value(&filtered_out).unwrap(),
        serde_json::to_value(&clean_out).unwrap(),
        "pinned future/undated/out-of-scope/excluded/unrelated hubs must NEVER leak or alter surviving scores"
    );

    // Also verify TunnelScope enforcement on execute(SearchNotes)
    let resp = index.execute(&TunnelRequest::SearchNotes {
        query: "K8S".to_owned(),
        prefix: None,
        tag: None,
        frontmatter: fm_filters.to_vec(),
        as_of: Some("2024-12-31".to_owned()),
        as_of_field: None,
        strict_as_of: true,
        limit: Some(10),
        scope: TunnelScope {
            path_prefix: Some("research".to_owned()),
            tag: Some("equity".to_owned()),
        },
    });
    let resp_json = serde_json::to_string(&resp).expect("serialize tunnel response");
    assert!(resp_json.contains("research/k8s_2024.md"));
    assert!(!resp_json.contains("hub_2025.md"));
    assert!(!resp_json.contains("hub_undated.md"));
    assert!(!resp_json.contains("biotech_hub.md"));
    assert!(!resp_json.contains("old_hub.md"));
    assert!(!resp_json.contains("unrelated_hub.md"));

    // Honest abstention: query matching nothing returns 0 hits even with pinned hubs
    let abstention = index
        .mcp_search("nonexistent_quantum_flux_capacitor_999", None, None, Some(5))
        .expect("abstention search");
    assert!(abstention.hits.is_empty());
}

#[test]
fn local_adaptation_emits_zero_bytes_on_tunnel_and_mcp_wire() {
    let tmp = TempDirGuard::new("zero_wire");
    let vault = build_personal_kb_fixture(tmp.path());
    let mut index = LocalVaultIndex::load(&vault, false).expect("load vault");

    let sentinel_term = "SENTINEL_LOCAL_ACRONYM_991";
    let sentinel_note = "PRIVATE_LOCAL_HUB_NOTE_NEVER_UPLOAD_773";
    let state_dir = tmp.path().join("secret_local_adaptation_dir_442");

    let mut state = VaultAdaptationState::new(index.adaptation_fingerprint());
    state.enabled = true;
    state
        .add_glossary_expansions(sentinel_term, &["kubernetes".to_owned()])
        .expect("add sentinel glossary");
    state
        .pin_hub_note(
            "infra/cluster_ingress.md",
            Some(1.0),
            Some(12),
            Some(sentinel_note.to_owned()),
        )
        .expect("pin sentinel hub");
    let store = AdaptationStore::new(state_dir.clone());
    let saved_path = store.save_atomic(&state).expect("save adaptation state");
    let saved_path_str = saved_path.display().to_string();
    index.set_adaptation(Some(state));

    // 1. Tunnel SearchNotes response must contain 0 bytes of adaptation metadata/sentinels
    let tunnel_resp = index.execute(&TunnelRequest::SearchNotes {
        query: sentinel_term.to_owned(),
        prefix: None,
        tag: None,
        frontmatter: Vec::new(),
        as_of: None,
        as_of_field: None,
        strict_as_of: false,
        limit: Some(5),
        scope: TunnelScope::default(),
    });
    let tunnel_wire = serde_json::to_string(&tunnel_resp).expect("serialize tunnel resp");
    assert!(
        tunnel_wire.contains("infra/cluster_ingress.md"),
        "expected adapted hit in tunnel search"
    );
    for forbidden in [
        sentinel_note,
        "secret_local_adaptation_dir_442",
        &saved_path_str,
        "hub_notes",
        "glossary",
        "vault_fingerprint",
    ] {
        assert!(
            !tunnel_wire.contains(forbidden),
            "tunnel response must NEVER leak local adaptation state '{forbidden}': {tunnel_wire}"
        );
    }

    // 2. MCP vault_search & vault_status JSON payloads must contain 0 bytes of adaptation metadata
    let mcp_out = index
        .mcp_search(sentinel_term, None, None, Some(5))
        .expect("mcp search");
    let mcp_search_wire = serde_json::to_string(&vault_search_json_payload(&mcp_out, false)).unwrap();
    let mcp_status_wire = serde_json::to_string(&vault_status_json_payload(&index.mcp_status(), false)).unwrap();
    assert!(mcp_search_wire.contains("infra/cluster_ingress.md"));
    for wire in [&mcp_search_wire, &mcp_status_wire] {
        for forbidden in [
            sentinel_note,
            "secret_local_adaptation_dir_442",
            &saved_path_str,
            "hub_notes",
            "glossary",
            "adaptation",
        ] {
            assert!(
                !wire.contains(forbidden),
                "MCP wire payload must NEVER leak local adaptation state '{forbidden}': {wire}"
            );
        }
    }

    // 3. AgentConfig relay metadata & HeartbeatRequest must contain 0 bytes of adaptation config
    let cfg = AgentConfig {
        server: "https://example.invalid".to_owned(),
        token: "kbr_live_test".to_owned(),
        vault_path: vault.clone(),
        mounts: Vec::new(),
        previously_synced: false,
        llm: None,
        embeddings: None,
        auto_update: Some(false),
        ingest_mode: None,
        as_of_no_mtime_fallback: None,
        adaptation: Some(AgentAdaptationConfig {
            enabled: true,
            state_dir: Some(state_dir),
        }),
    };
    let relay_meta = cfg.llm_relay_metadata();
    let hb = HeartbeatRequest {
        status: "online".to_owned(),
        status_message: None,
        vault_revision: Some(1),
        file_count: Some(9),
        staged_note_count: Some(0),
        agent_version: "0.11.0".to_owned(),
        llm_relay_available: Some(relay_meta.available),
        llm_provider_label: relay_meta.provider_label,
        llm_model: relay_meta.model,
        llm_reasoning_effort: relay_meta.reasoning_effort,
        recent_index_updates: Vec::new(),
    };
    let hb_wire = serde_json::to_string(&hb).unwrap();
    assert!(!hb_wire.contains("adaptation"));
    assert!(!hb_wire.contains("secret_local_adaptation_dir_442"));
}

#[test]
fn cli_adaptation_subcommands_roundtrip_enable_inspect_disable_reset_and_mcp_zero_leak() {
    let tmp = TempDirGuard::new("cli_roundtrip");
    let vault = build_personal_kb_fixture(tmp.path());
    let adapt_dir = tmp.path().join("adaptation_cache");
    let matching_cfg_path = tmp.path().join("matching_config.json");
    let unrelated_vault = tmp.path().join("other_vault");
    std::fs::create_dir_all(&unrelated_vault).expect("mkdir other_vault");
    let unrelated_cfg_path = tmp.path().join("unrelated_config.json");

    save_config(
        &matching_cfg_path,
        &AgentConfig {
            server: "https://example.invalid".to_owned(),
            token: "kbr_live_matching".to_owned(),
            vault_path: vault.clone(),
            mounts: Vec::new(),
            previously_synced: false,
            llm: None,
            embeddings: None,
            auto_update: Some(false),
            ingest_mode: None,
            as_of_no_mtime_fallback: None,
            adaptation: None,
        },
    )
    .expect("save matching config");
    save_config(
        &unrelated_cfg_path,
        &AgentConfig {
            server: "https://example.invalid".to_owned(),
            token: "kbr_live_unrelated".to_owned(),
            vault_path: unrelated_vault.clone(),
            mounts: Vec::new(),
            previously_synced: false,
            llm: None,
            embeddings: None,
            auto_update: Some(false),
            ingest_mode: None,
            as_of_no_mtime_fallback: None,
            adaptation: None,
        },
    )
    .expect("save unrelated config");

    let initial_vault_hashes = snapshot_vault_hashes(&vault);
    let bin = env!("CARGO_BIN_EXE_kb-rag-agent");
    let vault_str = vault.display().to_string();
    let adapt_dir_str = adapt_dir.display().to_string();
    let matching_cfg_str = matching_cfg_path.display().to_string();
    let unrelated_cfg_str = unrelated_cfg_path.display().to_string();

    let run_cli = |args: &[&str], extra_envs: &[(&str, &str)]| -> Value {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env("RUST_LOG", "info")
            .env_remove("KB_RAG_VAULT_PATH")
            .env_remove("KB_RAG_AGENT_CONFIG")
            .env_remove("KB_RAG_ADAPTATION_ENABLED")
            .env_remove("KB_RAG_ADAPTATION_DIR");
        for (k, v) in extra_envs {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("spawn kb-rag-agent");
        assert!(
            out.status.success(),
            "CLI {:?} failed: stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}\nraw:\n{stdout}"))
    };

    // 1. Default status is disabled, absent, 0 B server retention
    let status0 = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "status",
            "--vault",
            &vault_str,
            "--adaptation-dir",
            &adapt_dir_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(status0["enabled"], false);
    assert_eq!(status0["state_exists"], false);
    assert_eq!(status0["server_retention_bytes"], 0);
    assert_eq!(status0["local_only"], true);

    // 2. Search "NISA" before adding/enabling returns 0 hits
    let search0 = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "search",
            "NISA",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[("KB_RAG_ADAPTATION_DIR", &adapt_dir_str)],
    );
    assert_eq!(search0["returned"], 0);

    // 3. Add glossary term WITHOUT enabling: remains disabled by default!
    let add_gloss = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "glossary-add",
            "NISA",
            "jp_tax_exempt_quota",
            "--vault",
            &vault_str,
            "--adaptation-dir",
            &adapt_dir_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(add_gloss["term"], "nisa");
    assert_eq!(add_gloss["added"], 1);
    assert_eq!(add_gloss["status"]["enabled"], false);

    let search_still_off = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "search",
            "NISA",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[("KB_RAG_ADAPTATION_DIR", &adapt_dir_str)],
    );
    assert_eq!(
        search_still_off["returned"], 0,
        "adding glossary entries must not activate adaptation until explicitly enabled"
    );

    // 4. Pin local hub note
    let pin = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "hub-pin",
            "architecture/platform_hub.md",
            "--weight",
            "1.0",
            "--citations",
            "9",
            "--note",
            "LOCAL_ONLY_PIN_SENTINEL",
            "--vault",
            &vault_str,
            "--adaptation-dir",
            &adapt_dir_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(pin["rel_path"], "architecture/platform_hub.md");
    assert_eq!(pin["entry"]["pinned"], true);
    assert_eq!(pin["entry"]["citation_count"], 9);

    // 5. Enable against unrelated config first -> must NOT mutate unrelated config.json and must report config_enabled: null
    let unrelated_enabled = run_cli(
        &[
            "--config",
            &unrelated_cfg_str,
            "adaptation",
            "enable",
            "--vault",
            &vault_str,
            "--adaptation-dir",
            &adapt_dir_str,
            "--json",
        ],
        &[],
    );
    assert!(
        unrelated_enabled["config_enabled"].is_null(),
        "enable against unrelated config must report config_enabled=null, got: {unrelated_enabled}"
    );
    assert!(
        load_config(&unrelated_cfg_path).unwrap().adaptation.is_none(),
        "unrelated config.json must never be mutated when targeting another --vault"
    );

    // 5b. Per-process KB_RAG_ADAPTATION_DIR override must NOT be persisted into matching config.json's state_dir
    let per_proc_dir = tmp.path().join("ephemeral_env_adapt_dir");
    let per_proc_dir_str = per_proc_dir.display().to_string();
    let env_enabled = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "enable",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[("KB_RAG_ADAPTATION_DIR", &per_proc_dir_str)],
    );
    assert_eq!(env_enabled["enabled"], true);
    assert_eq!(
        load_config(&matching_cfg_path).unwrap().adaptation_state_dir(),
        None,
        "KB_RAG_ADAPTATION_DIR env override must remain per-process and not overwrite config.json state_dir"
    );

    // 6. Enable against matching config -> updates both state file (0600) and matching config.json
    let enabled = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "enable",
            "--vault",
            &vault_str,
            "--adaptation-dir",
            &adapt_dir_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(enabled["enabled"], true);
    let state_file_path = PathBuf::from(enabled["state_path"].as_str().unwrap());
    assert!(state_file_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&state_file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let reloaded_cfg = load_config(&matching_cfg_path).unwrap();
    assert!(reloaded_cfg.adaptation_enabled());
    assert_eq!(reloaded_cfg.adaptation_state_dir(), Some(adapt_dir.as_path()));

    // 7. Inspect shows full glossary & hub state
    let inspected = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "inspect",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(inspected["status"]["enabled"], true);
    assert_eq!(inspected["state"]["glossary"]["nisa"], json!(["jp_tax_exempt_quota"]));
    assert_eq!(
        inspected["state"]["hub_notes"]["architecture/platform_hub.md"]["pinned"],
        true
    );

    // 8. One-shot CLI search now recalls NISA and promotes pinned hub note
    let search_nisa = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "search",
            "NISA",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(search_nisa["hits"][0]["file_path"], "finance/retirement_accounts.md");

    let search_hub = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "search",
            "service mesh telemetry",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(search_hub["hits"][0]["file_path"], "architecture/platform_hub.md");

    // 9. Standalone MCP stdio applies enabled local adaptation and leaks 0 B of adaptation state
    {
        let mut child = ChildGuard::new(
            Command::new(bin)
                .args(["--config", &matching_cfg_str, "mcp", "--vault", &vault_str])
                .env_remove("KB_RAG_VAULT_PATH")
                .env_remove("KB_RAG_ADAPTATION_ENABLED")
                .env("KB_RAG_ADAPTATION_DIR", &adapt_dir_str)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn mcp"),
        );
        let mut stdin = child.as_mut().stdin.take().unwrap();
        let stdout = child.as_mut().stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);

        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "vault_search", "arguments": { "query": "NISA" } }
            })
        )
        .unwrap();
        stdin.flush().unwrap();

        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(
            line.contains("finance/retirement_accounts.md"),
            "MCP search line={line}"
        );
        assert!(
            !line.contains("LOCAL_ONLY_PIN_SENTINEL") && !line.contains("adaptation_cache"),
            "MCP wire response leaked local adaptation data: {line}"
        );
        drop(stdin);
    }

    // 10. Env kill-switch immediately disables adaptation without modifying state file
    let search_env_off = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "search",
            "NISA",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[("KB_RAG_ADAPTATION_ENABLED", "false")],
    );
    assert_eq!(search_env_off["returned"], 0);

    // 11. Disable preserves entries while immediately stopping search boosts
    let disabled = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "disable",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["glossary_count"], 1);
    assert_eq!(disabled["hub_note_count"], 1);

    let search_disabled = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "search",
            "NISA",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(search_disabled["returned"], 0);

    // 12. Remove & unpin round-trip
    let rm_gloss = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "glossary-remove",
            "NISA",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(rm_gloss["removed"], true);
    assert_eq!(rm_gloss["status"]["glossary_count"], 0);

    let unpin = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "hub-unpin",
            "architecture/platform_hub.md",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(unpin["removed"], true);
    assert_eq!(unpin["status"]["hub_note_count"], 0);

    // 13. Reset deletes local state file cleanly and NEVER touches vault files
    let reset = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "reset",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(reset["reset"], true);
    assert_eq!(reset["state_file_removed"], true);
    assert_eq!(reset["status"]["enabled"], false);
    assert_eq!(reset["status"]["state_exists"], false);
    assert!(!state_file_path.exists());

    // 14. Glossary-remove / hub-unpin when no state file exists must report state_exists=false
    let rm_absent = run_cli(
        &[
            "--config",
            &matching_cfg_str,
            "adaptation",
            "glossary-remove",
            "NISA",
            "--vault",
            &vault_str,
            "--json",
        ],
        &[],
    );
    assert_eq!(rm_absent["removed"], false);
    assert_eq!(rm_absent["status"]["state_exists"], false);

    // 15. Corrupted state file must fail loudly instead of being wiped by mutating CLI commands
    std::fs::write(&state_file_path, "{corrupt json").expect("write corrupt state");
    let corrupt_out = Command::new(bin)
        .args([
            "--config",
            &matching_cfg_str,
            "adaptation",
            "enable",
            "--vault",
            &vault_str,
        ])
        .env_remove("KB_RAG_VAULT_PATH")
        .env_remove("KB_RAG_AGENT_CONFIG")
        .env_remove("KB_RAG_ADAPTATION_ENABLED")
        .env_remove("KB_RAG_ADAPTATION_DIR")
        .output()
        .expect("run enable on corrupt state");
    assert!(
        !corrupt_out.status.success(),
        "enable must refuse to wipe a corrupted state file"
    );
    assert_eq!(
        std::fs::read_to_string(&state_file_path).unwrap(),
        "{corrupt json",
        "corrupted state file must remain untouched until user fixes or resets it"
    );

    // Confirm vault files were never touched across the entire lifecycle
    assert_eq!(
        snapshot_vault_hashes(&vault),
        initial_vault_hashes,
        "local adaptation must NEVER mutate any vault file"
    );
    let fp = vault_adaptation_fingerprint(&[VaultMount {
        name: String::new(),
        path: vault,
    }]);
    assert_eq!(enabled["vault_fingerprint"], fp);
}
