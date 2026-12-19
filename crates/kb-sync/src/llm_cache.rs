use serde_json::{Value, json};

/// Generous runaway-protection completion token ceiling (`>= 4096`) used across BYOK,
/// Agent LLM Relay, and live `kb-eval` runs so real cited answers are never truncated while
/// runaway repetition loops are bounded.
pub const DEFAULT_RUNAWAY_MAX_TOKENS: u32 = 4096;

/// Minimum runaway completion token ceiling for reasoning/thinking models so extended
/// chain-of-thought (`reasoning_content`) does not truncate `submit_answer` JSON payloads.
pub const REASONING_MODEL_MIN_MAX_TOKENS: u32 = 8192;

/// Official-source-backed provider prompt-caching strategy derived strictly from
/// endpoint host and model ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptCacheStrategy {
    /// Automatic implicit server-side prefix cache (DeepSeek `api.deepseek.com`,
    /// Zhipu GLM `open.bigmodel.cn` / `api.z.ai`): send zero extra cache fields.
    ImplicitAuto,
    /// OpenAI (`api.openai.com`): automatic prefix cache (`>= 1,024` tokens) with optional
    /// stable per-vault `prompt_cache_key` for shard routing.
    OpenAiPromptCacheKey,
    /// Explicit `cache_control: {"type": "ephemeral"}` breakpoint on the stable system
    /// content block: ONLY DashScope Qwen (`dashscope*.aliyuncs.com`) and OpenRouter
    /// (`openrouter.ai`) for `anthropic/*`, `alibaba/*`, or `qwen/*` models.
    ExplicitSystemCacheControl,
    /// Unknown, custom, or local endpoints (Ollama, LM Studio, vLLM, arbitrary proxies)
    /// and implicit-only OpenRouter models (`openai/*`, `deepseek/*`, `google/gemini-*`, etc.):
    /// send zero non-standard fields.
    None,
}

/// Parsed OpenAI-compatible token usage normalized across DeepSeek, Zhipu GLM, OpenAI,
/// DashScope Qwen, and OpenRouter usage shapes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParsedTokenUsage {
    pub prompt_tokens: u32,
    pub cached_prompt_tokens: u32,
    pub cache_miss_prompt_tokens: Option<u32>,
    pub completion_tokens: u32,
}

/// Derives an opaque, deterministic, per-vault `prompt_cache_key` (`<= 64` ASCII chars)
/// for OpenAI shard routing without revealing vault names, user IDs, or raw numeric IDs.
#[must_use]
pub fn stable_vault_prompt_cache_key(vault_id: i64) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kb-rag:prompt-cache-key:v1:");
    hasher.update(&vault_id.to_le_bytes());
    let hex = hasher.finalize().to_hex();
    format!("kbr-v1-{}", &hex[..24])
}

/// Extracts a normalized lowercase ASCII hostname from an `http://` or `https://` base URL.
///
/// Rejects embedded credentials (`user@host`), whitespace/control characters, and invalid ports
/// so spoofed URLs can never match a cloud provider allowlist.
#[must_use]
pub fn extract_normalized_host(base_url: &str) -> Option<String> {
    let trimmed = base_url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return None;
    }

    let (scheme, rest) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let host_raw = if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let ipv6 = &after_open[..close_idx];
        let tail = &after_open[close_idx + 1..];
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        ipv6
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        h
    } else {
        authority
    };

    let normalized = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() { None } else { Some(normalized) }
}

fn is_dashscope_host(host: &str) -> bool {
    host.strip_suffix(".aliyuncs.com")
        .is_some_and(|label| !label.contains('.') && label.starts_with("dashscope"))
}

fn is_dashscope_qwen_model(model: &str) -> bool {
    let lower = model.trim().to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("alibaba/")
        .or_else(|| lower.strip_prefix("qwen/"))
        .unwrap_or(lower.as_str());
    stripped.starts_with("qwen") || stripped.starts_with("qwq") || stripped.starts_with("qvq")
}

fn is_openrouter_explicit_cache_model(model: &str) -> bool {
    let lower = model.trim().to_ascii_lowercase();
    lower.starts_with("anthropic/") || lower.starts_with("alibaba/") || lower.starts_with("qwen/")
}

fn has_model_token(model_name: &str, target: &str) -> bool {
    model_name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == target)
}

fn is_openai_reasoning_model(model: &str) -> bool {
    let lower = model.trim().to_ascii_lowercase();
    let model_name = lower.rsplit_once('/').map_or(lower.as_str(), |(_, tail)| tail);
    let base_name = model_name.split_once(':').map_or(model_name, |(base, _)| base);
    base_name == "o1"
        || base_name.starts_with("o1-")
        || base_name == "o3"
        || base_name.starts_with("o3-")
        || base_name == "o4"
        || base_name.starts_with("o4-")
        || base_name == "gpt-5"
        || base_name.starts_with("gpt-5-")
        || base_name.starts_with("gpt-5.")
}

/// Returns `true` when `model_id` on `api.openai.com` rejects custom `temperature` values
/// (`o1`, `o3`, `o4`, `gpt-5` families).
#[must_use]
pub fn is_openai_fixed_temperature_model(base_url: &str, model_id: &str) -> bool {
    extract_normalized_host(base_url).as_deref() == Some("api.openai.com") && is_openai_reasoning_model(model_id)
}

/// Returns `true` when `(base_url, model_id)` targets a DeepSeek thinking model that emits
/// `reasoning_content` and requires echoing it back on multi-turn tool calls.
#[must_use]
pub fn is_deepseek_thinking_model(base_url: &str, model_id: &str) -> bool {
    let lower = model_id.trim().to_ascii_lowercase();
    let model_name = lower.rsplit_once('/').map_or(lower.as_str(), |(_, tail)| tail);
    let is_deepseek =
        lower.contains("deepseek") || extract_normalized_host(base_url).as_deref() == Some("api.deepseek.com");
    if !is_deepseek {
        return false;
    }
    model_name.contains("reasoner")
        || model_name.contains("thinking")
        || has_model_token(model_name, "pro")
        || has_model_token(model_name, "r1")
}

/// Returns `true` when `model_id` denotes a reasoning/thinking model requiring expanded
/// completion token headroom (`>= REASONING_MODEL_MIN_MAX_TOKENS`).
#[must_use]
pub fn is_reasoning_model(model_id: &str) -> bool {
    let lower = model_id.trim().to_ascii_lowercase();
    let model_name = lower.rsplit_once('/').map_or(lower.as_str(), |(_, tail)| tail);
    let is_deepseek = lower.contains("deepseek");
    model_name.contains("reasoner")
        || model_name.contains("thinking")
        || (is_deepseek && has_model_token(model_name, "pro"))
        || has_model_token(model_name, "r1")
        || model_name.starts_with("qwq")
        || is_openai_reasoning_model(model_id)
}

/// Returns `true` when an outbound assistant message should include `"reasoning_content"`.
///
/// Always emits non-empty `reasoning_content` when present; emits an empty string only for
/// DeepSeek thinking models so non-DeepSeek OpenAI-compatible endpoints never receive
/// unexpected null or empty `reasoning_content` fields.
#[must_use]
pub fn should_emit_reasoning_content(base_url: &str, model_id: &str, reasoning_content: Option<&str>) -> bool {
    match reasoning_content {
        Some(rc) if !rc.is_empty() => true,
        Some(_) => is_deepseek_thinking_model(base_url, model_id),
        None => false,
    }
}

/// Classifies the provider prompt-caching strategy strictly from `(base_url, model)`.
#[must_use]
pub fn classify_prompt_cache_strategy(base_url: &str, model: &str) -> PromptCacheStrategy {
    let Some(host) = extract_normalized_host(base_url) else {
        return PromptCacheStrategy::None;
    };

    match host.as_str() {
        "api.deepseek.com" | "open.bigmodel.cn" | "api.z.ai" => PromptCacheStrategy::ImplicitAuto,
        "api.openai.com" => PromptCacheStrategy::OpenAiPromptCacheKey,
        "openrouter.ai" => {
            if is_openrouter_explicit_cache_model(model) {
                PromptCacheStrategy::ExplicitSystemCacheControl
            } else {
                PromptCacheStrategy::None
            }
        }
        _ if is_dashscope_host(&host) => {
            if is_dashscope_qwen_model(model) {
                PromptCacheStrategy::ExplicitSystemCacheControl
            } else {
                PromptCacheStrategy::None
            }
        }
        _ => PromptCacheStrategy::None,
    }
}

/// Applies a generous runaway completion ceiling (`max_tokens`, or `max_completion_tokens`
/// for OpenAI reasoning models on `api.openai.com`) to a `/chat/completions` JSON payload.
pub fn apply_runaway_max_tokens(base_url: &str, model: &str, body: &mut Value, max_tokens: u32) {
    let Some(obj) = body.as_object_mut() else {
        return;
    };
    let use_max_completion_tokens =
        extract_normalized_host(base_url).as_deref() == Some("api.openai.com") && is_openai_reasoning_model(model);
    if use_max_completion_tokens {
        obj.remove("max_tokens");
        obj.insert("max_completion_tokens".to_owned(), json!(max_tokens));
    } else {
        obj.remove("max_completion_tokens");
        obj.insert("max_tokens".to_owned(), json!(max_tokens));
    }
}

/// Applies strict host/model-gated prompt-caching hints to an OpenAI-compatible
/// `/chat/completions` request payload in-place.
///
/// Guarantees:
/// - **DeepSeek (`api.deepseek.com`)**: zero extra fields.
/// - **Zhipu GLM (`open.bigmodel.cn`, `api.z.ai`)**: zero extra fields (never sends `cache_control`).
/// - **OpenAI (`api.openai.com`)**: adds top-level `prompt_cache_key` only when provided.
/// - **OpenRouter (`openrouter.ai`)**: adds `cache_control: {"type": "ephemeral"}` on the stable
///   system content block ONLY for `anthropic/*`, `alibaba/*`, and `qwen/*`; leaves `openai/*`,
///   `deepseek/*`, `google/gemini-*`, etc. untouched and never sets `provider.order`.
/// - **DashScope Qwen (`dashscope*.aliyuncs.com`)**: adds `cache_control: {"type": "ephemeral"}`
///   on the stable system content block.
/// - **Custom / Local (Ollama, LM Studio, vLLM, unknown hosts)**: zero non-standard fields.
pub fn apply_prompt_cache_hints(
    base_url: &str,
    model: &str,
    body: &mut Value,
    prompt_cache_key: Option<&str>,
) -> PromptCacheStrategy {
    let strategy = classify_prompt_cache_strategy(base_url, model);

    match strategy {
        PromptCacheStrategy::OpenAiPromptCacheKey => {
            if let Some(key) = prompt_cache_key.map(str::trim).filter(|k| !k.is_empty())
                && let Some(obj) = body.as_object_mut()
            {
                obj.insert("prompt_cache_key".to_owned(), Value::String(key.to_owned()));
            }
        }
        PromptCacheStrategy::ExplicitSystemCacheControl => {
            inject_ephemeral_cache_control_on_system_message(body);
        }
        PromptCacheStrategy::ImplicitAuto | PromptCacheStrategy::None => {}
    }

    strategy
}

fn inject_ephemeral_cache_control_on_system_message(body: &mut Value) {
    let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };

    let Some(system_msg) = messages
        .iter_mut()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("system"))
    else {
        return;
    };

    let Some(content) = system_msg.get_mut("content") else {
        return;
    };

    match content {
        Value::String(text) if !text.is_empty() => {
            let owned = std::mem::take(text);
            *content = json!([{
                "type": "text",
                "text": owned,
                "cache_control": { "type": "ephemeral" },
            }]);
        }
        Value::Array(parts) => {
            if let Some(target_part) = parts
                .iter_mut()
                .rev()
                .find(|part| part.get("type").and_then(Value::as_str) == Some("text"))
                && let Some(obj) = target_part.as_object_mut()
            {
                obj.entry("cache_control".to_owned())
                    .or_insert_with(|| json!({ "type": "ephemeral" }));
            }
        }
        _ => {}
    }
}

/// Parses OpenAI-compatible `usage` objects across DeepSeek (`prompt_cache_hit_tokens` +
/// `prompt_cache_miss_tokens`), OpenAI/Qwen/GLM/OpenRouter (`prompt_tokens_details.cached_tokens`),
/// and Anthropic-style (`cache_read_input_tokens`) responses.
#[must_use]
pub fn parse_openai_usage(usage_obj: &Value) -> ParsedTokenUsage {
    let cache_hit_deepseek = usage_obj.get("prompt_cache_hit_tokens").and_then(Value::as_u64);
    let cache_miss_deepseek = usage_obj.get("prompt_cache_miss_tokens").and_then(Value::as_u64);
    let details_cached = usage_obj
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64);
    let anthropic_cached = usage_obj.get("cache_read_input_tokens").and_then(Value::as_u64);

    let mut raw_prompt = usage_obj.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0);
    if raw_prompt == 0 && (cache_hit_deepseek.is_some() || cache_miss_deepseek.is_some()) {
        raw_prompt = cache_hit_deepseek
            .unwrap_or(0)
            .saturating_add(cache_miss_deepseek.unwrap_or(0));
    }

    let raw_cached = [cache_hit_deepseek, details_cached, anthropic_cached]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(0)
        .min(raw_prompt);

    let raw_completion = usage_obj.get("completion_tokens").and_then(Value::as_u64).unwrap_or(0);

    ParsedTokenUsage {
        prompt_tokens: u32::try_from(raw_prompt).unwrap_or(u32::MAX),
        cached_prompt_tokens: u32::try_from(raw_cached).unwrap_or(u32::MAX),
        cache_miss_prompt_tokens: cache_miss_deepseek.map(|v| u32::try_from(v).unwrap_or(u32::MAX)),
        completion_tokens: u32::try_from(raw_completion).unwrap_or(u32::MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_body(model: &str) -> Value {
        json!({
            "model": model,
            "temperature": 0.0,
            "messages": [
                { "role": "system", "content": "You are KB-RAG.\n\n<vault_map>\n# Vault Map\n</vault_map>" },
                { "role": "user", "content": "Explain IFRS 17 CSM." }
            ],
            "tools": [{ "type": "function", "function": { "name": "search_notes" } }]
        })
    }

    #[test]
    fn stable_vault_prompt_cache_key_is_deterministic_opaque_and_bounded() {
        let k1 = stable_vault_prompt_cache_key(42);
        let k2 = stable_vault_prompt_cache_key(42);
        let k_other = stable_vault_prompt_cache_key(43);
        assert_eq!(k1, k2);
        assert_ne!(k1, k_other);
        assert!(k1.starts_with("kbr-v1-"));
        assert!(k1.len() <= 64);
        assert!(!k1.contains("42"));
    }

    #[test]
    fn host_extraction_rejects_spoofed_credentials_and_subdomains() {
        assert_eq!(
            extract_normalized_host("https://API.OPENAI.COM./v1").as_deref(),
            Some("api.openai.com")
        );
        assert_eq!(
            extract_normalized_host("https://openrouter.ai:443/api/v1").as_deref(),
            Some("openrouter.ai")
        );
        assert_eq!(extract_normalized_host("https://api.openai.com@evil.com/v1"), None);
        assert_eq!(extract_normalized_host("ftp://api.openai.com/v1"), None);
        assert_eq!(
            classify_prompt_cache_strategy("https://api.openai.com.evil.com/v1", "gpt-4o"),
            PromptCacheStrategy::None
        );
        assert_eq!(
            classify_prompt_cache_strategy("https://dashscope.evil.aliyuncs.com/v1", "qwen-plus"),
            PromptCacheStrategy::None
        );
        assert_eq!(
            classify_prompt_cache_strategy("https://evil.com/openrouter.ai/v1", "anthropic/claude-sonnet-4"),
            PromptCacheStrategy::None
        );
    }

    #[test]
    fn deepseek_and_zhipu_glm_send_zero_extra_cache_fields() {
        for (url, model) in [
            ("https://api.deepseek.com/v1", "deepseek-chat"),
            ("https://api.deepseek.com", "deepseek-reasoner"),
            ("https://open.bigmodel.cn/api/paas/v4", "glm-4.7-flash"),
            ("https://api.z.ai/api/paas/v4", "glm-4.5"),
        ] {
            let mut body = sample_body(model);
            let before = body.clone();
            let strategy = apply_prompt_cache_hints(url, model, &mut body, Some("kbr-v1-abc"));
            assert_eq!(strategy, PromptCacheStrategy::ImplicitAuto, "url={url}");
            assert_eq!(body, before, "implicit provider {url} must receive zero extra fields");
            assert!(body.get("prompt_cache_key").is_none());
            assert!(body.get("provider").is_none());
            assert!(body["messages"][0]["content"].is_string());
        }
    }

    #[test]
    fn openai_injects_prompt_cache_key_only_when_provided_and_leaves_messages_string() {
        let mut body = sample_body("gpt-4o-mini");
        let strategy =
            apply_prompt_cache_hints("https://api.openai.com/v1", "gpt-4o-mini", &mut body, Some("kbr-v1-a"));
        assert_eq!(strategy, PromptCacheStrategy::OpenAiPromptCacheKey);
        assert_eq!(body["prompt_cache_key"].as_str(), Some("kbr-v1-a"));
        assert!(body["messages"][0]["content"].is_string());
        assert!(body.get("provider").is_none());

        // Without key, omits prompt_cache_key cleanly.
        let mut no_key_body = sample_body("gpt-4o-mini");
        apply_prompt_cache_hints("https://api.openai.com/v1", "gpt-4o-mini", &mut no_key_body, None);
        assert!(no_key_body.get("prompt_cache_key").is_none());
    }

    #[test]
    fn openrouter_injects_cache_control_only_for_anthropic_alibaba_and_qwen_and_never_sets_provider_order() {
        for explicit_model in [
            "anthropic/claude-sonnet-4",
            "anthropic/claude-3.7-sonnet",
            "alibaba/qwen-2.5-72b-instruct",
            "qwen/qwen3-32b",
            "Qwen/Qwen3-235B-A22B",
        ] {
            let mut body = sample_body(explicit_model);
            let strategy = apply_prompt_cache_hints(
                "https://openrouter.ai/api/v1",
                explicit_model,
                &mut body,
                Some("kbr-v1-ignored"),
            );
            assert_eq!(strategy, PromptCacheStrategy::ExplicitSystemCacheControl);
            assert!(body.get("prompt_cache_key").is_none());
            assert!(body.get("provider").is_none(), "must never set provider.order");
            let parts = body["messages"][0]["content"]
                .as_array()
                .expect("system content converted to content blocks");
            assert_eq!(parts.len(), 1);
            assert_eq!(parts[0]["type"].as_str(), Some("text"));
            assert!(parts[0]["text"].as_str().unwrap().contains("<vault_map>"));
            assert_eq!(parts[0]["cache_control"], json!({ "type": "ephemeral" }));
            // User message stays a plain string.
            assert!(body["messages"][1]["content"].is_string());
        }

        for implicit_model in [
            "openai/gpt-4o-mini",
            "deepseek/deepseek-chat",
            "google/gemini-2.5-flash",
            "z-ai/glm-4.7-flash",
            "meta-llama/llama-3.3-70b-instruct",
        ] {
            let mut body = sample_body(implicit_model);
            let before = body.clone();
            let strategy = apply_prompt_cache_hints(
                "https://openrouter.ai/api/v1",
                implicit_model,
                &mut body,
                Some("kbr-v1-ignored"),
            );
            assert_eq!(strategy, PromptCacheStrategy::None, "model={implicit_model}");
            assert_eq!(
                body, before,
                "OpenRouter implicit model {implicit_model} must receive zero extra fields"
            );
            assert!(body.get("provider").is_none());
        }
    }

    #[test]
    fn dashscope_qwen_injects_cache_control_only_for_qwen_models_on_system_content_block() {
        for url in [
            "https://dashscope.aliyuncs.com/compatible-mode/v1",
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
            "https://dashscope-us.aliyuncs.com/compatible-mode/v1",
        ] {
            for qwen_model in ["qwen-flash", "qwen3-32b", "qwq-plus"] {
                let mut body = sample_body(qwen_model);
                let strategy = apply_prompt_cache_hints(url, qwen_model, &mut body, Some("kbr-v1-ignored"));
                assert_eq!(
                    strategy,
                    PromptCacheStrategy::ExplicitSystemCacheControl,
                    "url={url} model={qwen_model}"
                );
                assert!(body.get("prompt_cache_key").is_none());
                let parts = body["messages"][0]["content"].as_array().expect("content array");
                assert_eq!(parts[0]["cache_control"], json!({ "type": "ephemeral" }));
            }

            // Non-Qwen models hosted on DashScope must NOT receive cache_control blocks.
            for other_model in ["deepseek-v3", "deepseek-r1", "glm-4.5"] {
                let mut body = sample_body(other_model);
                let before = body.clone();
                let strategy = apply_prompt_cache_hints(url, other_model, &mut body, Some("kbr-v1-ignored"));
                assert_eq!(strategy, PromptCacheStrategy::None, "url={url} model={other_model}");
                assert_eq!(body, before);
            }
        }
    }

    #[test]
    fn local_and_custom_endpoints_receive_zero_non_standard_fields() {
        for (url, model) in [
            ("http://127.0.0.1:11434/v1", "qwen2.5:14b"),
            ("http://127.0.0.1:1234/v1", "local-model"),
            ("http://localhost:8000/v1", "anthropic/claude-sonnet-4"),
            ("https://llm-proxy.company.example/v1", "gpt-4o"),
        ] {
            let mut body = sample_body(model);
            let before = body.clone();
            let strategy = apply_prompt_cache_hints(url, model, &mut body, Some("kbr-v1-ignored"));
            assert_eq!(strategy, PromptCacheStrategy::None, "url={url}");
            assert_eq!(body, before, "custom/local endpoint {url} must stay untouched");
        }
    }

    #[test]
    fn runaway_max_tokens_uses_standard_key_and_openai_reasoning_key() {
        let mut std_body = sample_body("deepseek-chat");
        apply_runaway_max_tokens(
            "https://api.deepseek.com/v1",
            "deepseek-chat",
            &mut std_body,
            DEFAULT_RUNAWAY_MAX_TOKENS,
        );
        assert_eq!(std_body["max_tokens"].as_u64(), Some(4096));
        assert!(std_body.get("max_completion_tokens").is_none());

        for reasoning_model in ["o3-mini", "gpt-5", "gpt-5-mini", "gpt-5.1", "gpt-5.4"] {
            let mut oai_reasoning = sample_body(reasoning_model);
            apply_runaway_max_tokens(
                "https://api.openai.com/v1",
                reasoning_model,
                &mut oai_reasoning,
                DEFAULT_RUNAWAY_MAX_TOKENS,
            );
            assert!(
                oai_reasoning.get("max_tokens").is_none(),
                "model={reasoning_model} must not use max_tokens"
            );
            assert_eq!(oai_reasoning["max_completion_tokens"].as_u64(), Some(4096));
        }
    }

    #[test]
    fn parses_usage_across_deepseek_openai_qwen_glm_and_openrouter_formats() {
        // DeepSeek: prompt_cache_hit_tokens + prompt_cache_miss_tokens
        let ds = parse_openai_usage(&json!({
            "prompt_tokens": 1800,
            "prompt_cache_hit_tokens": 1476,
            "prompt_cache_miss_tokens": 324,
            "completion_tokens": 240
        }));
        assert_eq!(ds.prompt_tokens, 1800);
        assert_eq!(ds.cached_prompt_tokens, 1476);
        assert_eq!(ds.cache_miss_prompt_tokens, Some(324));
        assert_eq!(ds.completion_tokens, 240);

        // DeepSeek without explicit prompt_tokens (falls back to hit + miss)
        let ds_sum = parse_openai_usage(&json!({
            "prompt_cache_hit_tokens": 1200,
            "prompt_cache_miss_tokens": 300,
            "completion_tokens": 90
        }));
        assert_eq!(ds_sum.prompt_tokens, 1500);
        assert_eq!(ds_sum.cached_prompt_tokens, 1200);
        assert_eq!(ds_sum.cache_miss_prompt_tokens, Some(300));

        // OpenAI / DashScope Qwen / Zhipu GLM / OpenRouter: prompt_tokens_details.cached_tokens
        let oai = parse_openai_usage(&json!({
            "prompt_tokens": 2048,
            "prompt_tokens_details": { "cached_tokens": 1536 },
            "completion_tokens": 180
        }));
        assert_eq!(oai.prompt_tokens, 2048);
        assert_eq!(oai.cached_prompt_tokens, 1536);
        assert_eq!(oai.cache_miss_prompt_tokens, None);
        assert_eq!(oai.completion_tokens, 180);

        // Proxy emitting zero placeholder in prompt_cache_hit_tokens alongside nonzero details.cached_tokens
        let proxy = parse_openai_usage(&json!({
            "prompt_tokens": 1800,
            "prompt_cache_hit_tokens": 0,
            "prompt_tokens_details": { "cached_tokens": 1476 },
            "completion_tokens": 210
        }));
        assert_eq!(proxy.cached_prompt_tokens, 1476);

        // Clamps bogus cached_tokens > prompt_tokens cleanly
        let clamped = parse_openai_usage(&json!({
            "prompt_tokens": 500,
            "prompt_tokens_details": { "cached_tokens": 900 },
            "completion_tokens": 50
        }));
        assert_eq!(clamped.cached_prompt_tokens, 500);
    }

    #[test]
    fn reasoning_thinking_and_fixed_temperature_classifiers_match_provider_contracts() {
        for model in [
            "deepseek-reasoner",
            "deepseek-v4-pro",
            "deepseek-pro",
            "deepseek/deepseek-v4-pro",
            "deepseek/deepseek-r1",
            "deepseek/r1-0528",
        ] {
            assert!(is_reasoning_model(model), "expected reasoning model: {model}");
            assert!(
                is_deepseek_thinking_model("https://api.deepseek.com/v1", model),
                "expected DeepSeek thinking model: {model}"
            );
            assert!(should_emit_reasoning_content(
                "https://api.deepseek.com/v1",
                model,
                Some("")
            ));
            assert!(should_emit_reasoning_content(
                "https://api.deepseek.com/v1",
                model,
                Some("chain")
            ));
            assert!(!should_emit_reasoning_content(
                "https://api.deepseek.com/v1",
                model,
                None
            ));
        }

        for non_thinking in [
            "deepseek-chat",
            "deepseek-flash",
            "deepseek-prover-v2",
            "gpt-4o-mini",
            "qwen-plus",
            "r100-custom",
        ] {
            assert!(
                !is_reasoning_model(non_thinking),
                "unexpected reasoning model: {non_thinking}"
            );
            assert!(
                !is_deepseek_thinking_model("https://api.deepseek.com/v1", non_thinking),
                "unexpected DeepSeek thinking model: {non_thinking}"
            );
            assert!(!should_emit_reasoning_content(
                "https://api.openai.com/v1",
                non_thinking,
                Some("")
            ));
        }

        for oai_model in [
            "o1",
            "o1-mini",
            "o3",
            "o3-mini",
            "o4-mini",
            "gpt-5",
            "gpt-5-mini",
            "gpt-5.4",
        ] {
            assert!(is_reasoning_model(oai_model));
            assert!(is_openai_fixed_temperature_model(
                "https://api.openai.com/v1",
                oai_model
            ));
        }
        assert!(is_reasoning_model("openai/o4-mini"));
        assert!(is_reasoning_model("openai/o3:nitro"));
        assert!(is_reasoning_model("openai/o1:free"));
        assert!(is_reasoning_model("openai/gpt-5:nitro"));
        assert!(!is_openai_fixed_temperature_model(
            "https://openrouter.ai/api/v1",
            "openai/o4-mini"
        ));
        assert!(!is_openai_fixed_temperature_model(
            "https://api.deepseek.com/v1",
            "deepseek-reasoner"
        ));
    }
}
