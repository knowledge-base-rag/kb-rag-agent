use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use kb_vault::HeadingSpan;
use reqwest::{Client, redirect::Policy};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};

use crate::config::AgentEmbeddingsConfig;
pub use crate::config::EmbeddingPrefixMode;

/// Default calibrated cosine similarity floor before RRF fusion for standard (non-E5) models
/// such as BGE, Nomic, and OpenAI embeddings.
pub const DEFAULT_EMBEDDINGS_MIN_COSINE: f32 = 0.42;
/// Calibrated default cosine similarity floor for E5-family models (`intfloat/multilingual-e5-*`,
/// `e5-large-v2`, etc.), whose cosine similarities cluster tightly in `[0.78, 0.92]`.
pub const E5_DEFAULT_EMBEDDINGS_MIN_COSINE: f32 = 0.78;
/// Asymmetric E5 query prefix prepended before embedding search queries.
pub const E5_QUERY_PREFIX: &str = "query: ";
/// Asymmetric E5 passage prefix prepended before embedding indexed note chunks.
pub const E5_PASSAGE_PREFIX: &str = "passage: ";

/// Default batch size when sending chunks to an HTTP `/v1/embeddings` endpoint.
pub const DEFAULT_EMBED_BATCH_SIZE: usize = 32;
/// Default connect timeout for local or BYOK embedding endpoints.
pub const DEFAULT_EMBED_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default per-batch request timeout for corpus background embedding.
pub const DEFAULT_EMBED_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Default short timeout for live search query embedding so slow/offline servers never stall search.
pub const DEFAULT_QUERY_EMBED_TIMEOUT: Duration = Duration::from_secs(4);
/// Hard cap on a single HTTP embedding response body (16 MiB) to bound agent RAM.
pub const MAX_EMBEDDING_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed embedding dimensionality (protects against corrupt cache/malicious server).
pub const MAX_EMBEDDING_DIMS: usize = 8192;

/// Default chunker target size in characters (~240–300 tokens).
pub const DEFAULT_TARGET_CHUNK_CHARS: usize = 950;
/// Default chunker hard cap in characters (~350–400 tokens).
pub const DEFAULT_MAX_CHUNK_CHARS: usize = 1350;
/// Default chunker hard cap in lines per chunk.
pub const DEFAULT_MAX_CHUNK_LINES: usize = 22;
/// Default line overlap between consecutive chunks within the same heading section.
pub const DEFAULT_OVERLAP_LINES: usize = 2;
/// Overlap in characters when splitting an ultra-long single-line paragraph.
const LONG_LINE_OVERLAP_CHARS: usize = 140;

const VECTOR_CACHE_MAGIC: &[u8; 4] = b"KBRV";
const VECTOR_CACHE_VERSION: u32 = 1;
static CACHE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Object-safe boxed future alias used by [`EmbeddingProvider`] without extra proc-macro deps.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Effective runtime prefix transformation resolved from a model ID and configured [`EmbeddingPrefixMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedEmbeddingPrefixMode {
    /// Leave queries and passages unprefixed.
    None,
    /// Prepend `"query: "` to queries and `"passage: "` to passages (idempotently).
    E5,
}

impl fmt::Display for ResolvedEmbeddingPrefixMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::E5 => f.write_str("e5"),
        }
    }
}

/// Semantic role of text sent to an [`EmbeddingProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbeddingInputKind {
    Query,
    Passage,
}

/// Returns `true` when `model` identifies an E5-family embedding model using segment-boundary
/// matching (splitting on `/`, `-`, `_`, `:`, `.`, and whitespace and matching `"e5"`
/// case-insensitively).
///
/// Matches e.g. `intfloat/multilingual-e5-small`, `multilingual-e5-base`, `e5-large-v2`,
/// `e5-mistral-7b-instruct`, while rejecting `bge-m3`, `bge-base-en-v1.5`, `nomic-embed-text`,
/// `text-embedding-3-small`, and `model-fe5a`.
#[must_use]
pub fn is_e5_model_id(model: &str) -> bool {
    model
        .split(|c: char| matches!(c, '/' | '-' | '_' | ':' | '.') || c.is_whitespace())
        .any(|seg| seg.eq_ignore_ascii_case("e5"))
}

/// Return the calibrated default cosine similarity floor for `model`:
/// `0.78` for E5-family models and `0.42` ([`DEFAULT_EMBEDDINGS_MIN_COSINE`]) otherwise.
#[must_use]
pub fn default_min_cosine_for_model(model: &str) -> f32 {
    if is_e5_model_id(model) {
        E5_DEFAULT_EMBEDDINGS_MIN_COSINE
    } else {
        DEFAULT_EMBEDDINGS_MIN_COSINE
    }
}

/// Resolve the active prefix mode for `model` given the configured [`EmbeddingPrefixMode`].
#[must_use]
pub fn resolve_embedding_prefix_mode(model: &str, mode: EmbeddingPrefixMode) -> ResolvedEmbeddingPrefixMode {
    match mode {
        EmbeddingPrefixMode::Auto => {
            if is_e5_model_id(model) {
                ResolvedEmbeddingPrefixMode::E5
            } else {
                ResolvedEmbeddingPrefixMode::None
            }
        }
        EmbeddingPrefixMode::E5 => ResolvedEmbeddingPrefixMode::E5,
        EmbeddingPrefixMode::None => ResolvedEmbeddingPrefixMode::None,
    }
}

/// Compute the cache namespace key for `(model_id, resolved_prefix)`.
///
/// Preserves exact `model_id` compatibility when no prefix transformation is active (BGE, Ollama,
/// OpenAI, etc.) and adds a distinct fingerprint suffix when E5 prefixing is active so unprefixed
/// legacy E5 caches cleanly re-embed instead of mixing raw passages with prefixed queries.
#[must_use]
pub fn vector_cache_key_for_model(model_id: &str, resolved_prefix: ResolvedEmbeddingPrefixMode) -> Cow<'_, str> {
    match resolved_prefix {
        ResolvedEmbeddingPrefixMode::None => Cow::Borrowed(model_id),
        ResolvedEmbeddingPrefixMode::E5 => Cow::Owned(format!("{}|prefix=e5", model_id.trim())),
    }
}

/// Format an embedding input according to `resolved_prefix` and `kind`.
///
/// For [`ResolvedEmbeddingPrefixMode::E5`], prepends `"query: "` (for [`EmbeddingInputKind::Query`])
/// or `"passage: "` (for [`EmbeddingInputKind::Passage`]) idempotently without double-prefixing
/// inputs that already start with the matching prefix (case-insensitive, ignoring leading whitespace).
#[must_use]
pub fn format_embedding_input(
    resolved_prefix: ResolvedEmbeddingPrefixMode,
    kind: EmbeddingInputKind,
    text: &str,
) -> Cow<'_, str> {
    match resolved_prefix {
        ResolvedEmbeddingPrefixMode::None => Cow::Borrowed(text),
        ResolvedEmbeddingPrefixMode::E5 => {
            let prefix = match kind {
                EmbeddingInputKind::Query => E5_QUERY_PREFIX,
                EmbeddingInputKind::Passage => E5_PASSAGE_PREFIX,
            };
            let trimmed_start = text.trim_start();
            if trimmed_start
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            {
                Cow::Borrowed(text)
            } else {
                let mut out = String::with_capacity(prefix.len() + text.len());
                out.push_str(prefix);
                out.push_str(text);
                Cow::Owned(out)
            }
        }
    }
}

/// Clean async abstraction over client-side embedding providers (Step 1 HTTP/Ollama/BYOK,
/// Step 2 optional pure-Rust `candle` on-device provider).
///
/// Implementations MUST return L2-normalized vectors of consistent dimensionality matching
/// `inputs.len()`.
pub trait EmbeddingProvider: Send + Sync {
    /// Stable model identifier used for diagnostics and model-family defaults (e.g. `bge-m3`).
    fn model_id(&self) -> &str;

    /// Stable cache namespace key used to isolate in-memory and on-disk vectors across
    /// incompatible embedding configurations (such as model ID or active E5 prefixing).
    ///
    /// Defaults to [`Self::model_id`] when no prefix transformation is active.
    fn cache_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.model_id())
    }

    /// Known vector dimensionality, if discovered or statically fixed.
    fn dims(&self) -> Option<usize>;

    /// Embed a raw batch of strings into L2-normalized `f32` vectors.
    fn embed_batch<'a>(&'a self, inputs: &'a [String]) -> BoxFuture<'a, Result<Vec<Vec<f32>>>>;

    /// Embed a batch of corpus passages/chunks into L2-normalized `f32` vectors.
    ///
    /// Providers with asymmetric passage/query prefixes (such as E5) override this to apply
    /// passage formatting before sending inputs to the underlying endpoint.
    fn embed_passages<'a>(&'a self, inputs: &'a [String]) -> BoxFuture<'a, Result<Vec<Vec<f32>>>> {
        self.embed_batch(inputs)
    }

    /// Embed a single search query into an L2-normalized `f32` vector.
    ///
    /// Providers with asymmetric passage/query prefixes (such as E5) override this to apply
    /// query formatting before sending the input to the underlying endpoint.
    fn embed_query<'a>(&'a self, query: &'a str) -> BoxFuture<'a, Result<Vec<f32>>> {
        let owned = query.to_owned();
        Box::pin(async move {
            let batch = vec![owned];
            let mut out = self.embed_batch(&batch).await?;
            out.pop()
                .context("embedding provider returned empty vector list for single query")
        })
    }

    /// Convenience helper to embed a single query string.
    ///
    /// Delegates to [`Self::embed_query`] so callers using `embed_one` automatically receive
    /// model-aware query prefixing.
    fn embed_one<'a>(&'a self, input: &'a str) -> BoxFuture<'a, Result<Vec<f32>>> {
        self.embed_query(input)
    }
}

/// Normalize a non-empty finite vector in-place to unit L2 length.
pub fn l2_normalize_in_place(vec: &mut [f32]) -> Result<()> {
    if vec.is_empty() {
        bail!("embedding vector is empty");
    }
    if vec.len() > MAX_EMBEDDING_DIMS {
        bail!(
            "embedding dimensionality {} exceeds safety limit {MAX_EMBEDDING_DIMS}",
            vec.len()
        );
    }
    let mut sum_sq = 0.0_f64;
    for &v in vec.iter() {
        if !v.is_finite() {
            bail!("embedding vector contains non-finite value ({v})");
        }
        sum_sq += f64::from(v) * f64::from(v);
    }
    let norm = sum_sq.sqrt();
    if !norm.is_finite() || norm <= 1e-12 {
        bail!("embedding vector has zero norm");
    }
    let inv = (1.0 / norm) as f32;
    for v in vec.iter_mut() {
        *v *= inv;
    }
    Ok(())
}

/// Scalar `i8`-quantized unit vector (~4× smaller RAM & disk than `f32`).
#[derive(Debug, Clone, PartialEq)]
pub struct QuantizedVector {
    pub scale: f32,
    pub values: Vec<i8>,
}

/// Quantize an L2-normalized `f32` vector into symmetric scalar `i8` (`[-127, 127]`).
#[must_use]
pub fn quantize_unit_vector(vec: &[f32]) -> QuantizedVector {
    let max_abs = vec.iter().copied().map(f32::abs).fold(0.0_f32, f32::max);
    if max_abs <= 1e-12 || !max_abs.is_finite() {
        return QuantizedVector {
            scale: 0.0,
            values: vec![0_i8; vec.len()],
        };
    }
    let scale = max_abs / 127.0_f32;
    let inv_scale = 127.0_f32 / max_abs;
    let values = vec
        .iter()
        .map(|&x| (x * inv_scale).round().clamp(-127.0, 127.0) as i8)
        .collect();
    QuantizedVector { scale, values }
}

/// Fast cosine similarity between an L2-normalized `f32` query and a scalar `i8`-quantized unit vector.
#[inline]
#[must_use]
pub fn dot_f32_i8(query_unit: &[f32], chunk_i8: &[i8], scale: f32) -> f32 {
    if query_unit.len() != chunk_i8.len() || scale == 0.0 {
        return 0.0;
    }
    let mut acc0 = 0.0_f32;
    let mut acc1 = 0.0_f32;
    let mut acc2 = 0.0_f32;
    let mut acc3 = 0.0_f32;

    let (q_chunks, q_rem) = query_unit.as_chunks::<4>();
    let (c_chunks, c_rem) = chunk_i8.as_chunks::<4>();

    for (q, c) in q_chunks.iter().zip(c_chunks.iter()) {
        acc0 += q[0] * f32::from(c[0]);
        acc1 += q[1] * f32::from(c[1]);
        acc2 += q[2] * f32::from(c[2]);
        acc3 += q[3] * f32::from(c[3]);
    }
    let mut sum = (acc0 + acc1) + (acc2 + acc3);
    for (&q, &c) in q_rem.iter().zip(c_rem.iter()) {
        sum += q * f32::from(c);
    }
    (sum * scale).clamp(-1.0, 1.0)
}

/// Dequantize a scalar `i8` vector back to approximate `f32` values (primarily for diagnostics/tests).
#[must_use]
pub fn dequantize_to_f32(chunk_i8: &[i8], scale: f32) -> Vec<f32> {
    chunk_i8.iter().map(|&v| f32::from(v) * scale).collect()
}

/// Step 1 local/BYOK HTTP embedding provider supporting OpenAI-compatible `/v1/embeddings`
/// (Ollama `http://127.0.0.1:11434/v1`, LM Studio, vLLM, OpenAI, DashScope/Qwen, OpenRouter, Jina)
/// as well as Ollama's native `/api/embed` endpoint.
pub struct HttpEmbeddingProvider {
    http: Client,
    provider_id: String,
    endpoint_url: String,
    is_ollama_native: bool,
    model: String,
    resolved_prefix_mode: ResolvedEmbeddingPrefixMode,
    api_key: SecretString,
    batch_size: usize,
    request_timeout: Duration,
    learned_dims: AtomicUsize,
}

impl fmt::Debug for HttpEmbeddingProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpEmbeddingProvider")
            .field("provider_id", &self.provider_id)
            .field("endpoint_url", &self.endpoint_url)
            .field("is_ollama_native", &self.is_ollama_native)
            .field("model", &self.model)
            .field("resolved_prefix_mode", &self.resolved_prefix_mode)
            .field("has_api_key", &(!self.api_key.expose_secret().is_empty()))
            .field("batch_size", &self.batch_size)
            .field("dims", &self.dims())
            .finish()
    }
}

impl HttpEmbeddingProvider {
    /// Construct a validated [`HttpEmbeddingProvider`] from [`AgentEmbeddingsConfig`].
    pub fn new(config: &AgentEmbeddingsConfig) -> Result<Self> {
        let valid = config.normalized_and_validated()?;
        if crate::config::is_local_embed_provider(&valid.provider) {
            bail!(
                "provider '{}' uses the built-in on-device candle backend, not HttpEmbeddingProvider",
                valid.provider
            );
        }
        let (endpoint_url, is_ollama_native) = resolve_embedding_endpoint_url(&valid.base_url);
        let resolved_prefix_mode = resolve_embedding_prefix_mode(&valid.model, valid.prefix_mode.unwrap_or_default());

        crate::ensure_rustls_crypto_provider();
        let http = Client::builder()
            .connect_timeout(DEFAULT_EMBED_CONNECT_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .context("failed to build HTTP client for embeddings provider")?;

        Ok(Self {
            http,
            provider_id: valid.provider,
            endpoint_url,
            is_ollama_native,
            model: valid.model,
            resolved_prefix_mode,
            api_key: SecretString::from(valid.api_key),
            batch_size: DEFAULT_EMBED_BATCH_SIZE,
            request_timeout: DEFAULT_EMBED_REQUEST_TIMEOUT,
            learned_dims: AtomicUsize::new(0),
        })
    }

    #[must_use]
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size.clamp(1, 256);
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(100));
        self
    }

    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    #[must_use]
    pub fn resolved_prefix_mode(&self) -> ResolvedEmbeddingPrefixMode {
        self.resolved_prefix_mode
    }

    async fn embed_single_http_batch(&self, batch: &[String]) -> Result<Vec<Vec<f32>>> {
        let payload = if self.is_ollama_native {
            json!({
                "model": self.model,
                "input": batch,
            })
        } else {
            json!({
                "model": self.model,
                "input": batch,
                "encoding_format": "float",
            })
        };

        let mut req = self
            .http
            .post(&self.endpoint_url)
            .timeout(self.request_timeout)
            .json(&payload);

        let key = self.api_key.expose_secret();
        if !key.is_empty() {
            req = req.bearer_auth(key);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("embeddings HTTP request to '{}' failed", self.endpoint_url))?;

        let status = resp.status();
        let body = read_bounded_response_body(resp, MAX_EMBEDDING_RESPONSE_BYTES).await?;

        if !status.is_success() {
            let preview: String = String::from_utf8_lossy(&body).chars().take(300).collect();
            bail!(
                "embeddings endpoint '{}' returned HTTP {}: {}",
                self.endpoint_url,
                status.as_u16(),
                preview.trim()
            );
        }

        let parsed: Value = serde_json::from_slice(&body)
            .with_context(|| format!("failed to parse embeddings JSON response from '{}'", self.endpoint_url))?;

        let mut vectors = parse_embedding_response(&parsed, batch.len())?;
        let expected_dims = self.learned_dims.load(Ordering::Relaxed);
        let mut batch_dims = expected_dims;

        for vec in &mut vectors {
            l2_normalize_in_place(vec)?;
            if batch_dims == 0 {
                batch_dims = vec.len();
            } else if vec.len() != batch_dims {
                bail!(
                    "embeddings endpoint returned inconsistent dimensions: expected {batch_dims}, got {}",
                    vec.len()
                );
            }
        }

        if batch_dims > 0 && expected_dims == 0 {
            self.learned_dims.store(batch_dims, Ordering::Relaxed);
        }

        Ok(vectors)
    }
}

impl EmbeddingProvider for HttpEmbeddingProvider {
    fn model_id(&self) -> &str {
        &self.model
    }

    fn cache_key(&self) -> Cow<'_, str> {
        vector_cache_key_for_model(&self.model, self.resolved_prefix_mode)
    }

    fn dims(&self) -> Option<usize> {
        match self.learned_dims.load(Ordering::Relaxed) {
            0 => None,
            d => Some(d),
        }
    }

    fn embed_batch<'a>(&'a self, inputs: &'a [String]) -> BoxFuture<'a, Result<Vec<Vec<f32>>>> {
        Box::pin(async move {
            if inputs.is_empty() {
                return Ok(Vec::new());
            }
            let mut all_vectors = Vec::with_capacity(inputs.len());
            for chunk in inputs.chunks(self.batch_size) {
                let batch_vecs = self.embed_single_http_batch(chunk).await?;
                all_vectors.extend(batch_vecs);
            }
            Ok(all_vectors)
        })
    }

    fn embed_passages<'a>(&'a self, inputs: &'a [String]) -> BoxFuture<'a, Result<Vec<Vec<f32>>>> {
        if self.resolved_prefix_mode == ResolvedEmbeddingPrefixMode::None {
            return self.embed_batch(inputs);
        }
        Box::pin(async move {
            if inputs.is_empty() {
                return Ok(Vec::new());
            }
            let mut all_vectors = Vec::with_capacity(inputs.len());
            for chunk in inputs.chunks(self.batch_size) {
                let prefixed: Vec<String> = chunk
                    .iter()
                    .map(|text| {
                        format_embedding_input(self.resolved_prefix_mode, EmbeddingInputKind::Passage, text)
                            .into_owned()
                    })
                    .collect();
                let batch_vecs = self.embed_single_http_batch(&prefixed).await?;
                all_vectors.extend(batch_vecs);
            }
            Ok(all_vectors)
        })
    }

    fn embed_query<'a>(&'a self, query: &'a str) -> BoxFuture<'a, Result<Vec<f32>>> {
        let formatted =
            format_embedding_input(self.resolved_prefix_mode, EmbeddingInputKind::Query, query).into_owned();
        Box::pin(async move {
            let batch = vec![formatted];
            let mut out = self.embed_single_http_batch(&batch).await?;
            out.pop()
                .context("embedding provider returned empty vector list for single query")
        })
    }
}

fn resolve_embedding_endpoint_url(base_url: &str) -> (String, bool) {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.ends_with("/api/embed") {
        (trimmed.to_owned(), true)
    } else if trimmed.ends_with("/embeddings") {
        (trimmed.to_owned(), false)
    } else {
        (format!("{trimmed}/embeddings"), false)
    }
}

async fn read_bounded_response_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!("embeddings HTTP response ({len} bytes) exceeds limit ({max_bytes} bytes)");
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .context("failed to read embeddings HTTP response stream")?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            bail!("embeddings HTTP response body exceeded {max_bytes} bytes limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn parse_embedding_response(parsed: &Value, expected_count: usize) -> Result<Vec<Vec<f32>>> {
    // 1. Standard OpenAI format: `{ "data": [ { "index": 0, "embedding": [0.1, ...] }, ... ] }`
    if let Some(data) = parsed.get("data").and_then(Value::as_array) {
        if data.len() != expected_count {
            bail!(
                "embeddings response returned {} vectors for {} inputs",
                data.len(),
                expected_count
            );
        }
        let mut indexed: Vec<(usize, Vec<f32>)> = Vec::with_capacity(data.len());
        for (pos, item) in data.iter().enumerate() {
            let idx = item
                .get("index")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(pos);
            let raw_vec = item
                .get("embedding")
                .and_then(Value::as_array)
                .context("embeddings response item missing numeric 'embedding' array")?;
            let vec = parse_f32_array(raw_vec)?;
            indexed.push((idx, vec));
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        for (expected_idx, (actual_idx, _)) in indexed.iter().enumerate() {
            if *actual_idx != expected_idx {
                bail!(
                    "embeddings response indices are not contiguous 0..{expected_count} (found {actual_idx} at position {expected_idx})"
                );
            }
        }
        return Ok(indexed.into_iter().map(|(_, v)| v).collect());
    }

    // 2. Ollama native `/api/embed` format: `{ "embeddings": [ [0.1, ...], ... ] }`
    if let Some(embeddings) = parsed.get("embeddings").and_then(Value::as_array) {
        if embeddings.len() != expected_count {
            bail!(
                "Ollama embeddings response returned {} vectors for {} inputs",
                embeddings.len(),
                expected_count
            );
        }
        let mut out = Vec::with_capacity(embeddings.len());
        for item in embeddings {
            let raw_vec = item
                .as_array()
                .context("Ollama embeddings response entry is not a numeric array")?;
            out.push(parse_f32_array(raw_vec)?);
        }
        return Ok(out);
    }

    bail!("embeddings response missing 'data' (OpenAI) or 'embeddings' (Ollama) array")
}

fn parse_f32_array(arr: &[Value]) -> Result<Vec<f32>> {
    if arr.is_empty() {
        bail!("embedding vector array is empty");
    }
    if arr.len() > MAX_EMBEDDING_DIMS {
        bail!(
            "embedding dimensionality {} exceeds safety limit {MAX_EMBEDDING_DIMS}",
            arr.len()
        );
    }
    let mut out = Vec::with_capacity(arr.len());
    for val in arr {
        let num = val.as_f64().context("embedding vector contains non-numeric element")?;
        let f = num as f32;
        if !f.is_finite() {
            bail!("embedding vector contains non-finite number");
        }
        out.push(f);
    }
    Ok(out)
}

/// A heading-aware contextual Markdown chunk with exact 1-based line bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteChunk {
    pub start_line: u32,
    pub end_line: u32,
    pub heading_path: Option<String>,
    pub contextual_text: String,
    pub chunk_blake3: [u8; 32],
}

/// Configuration knobs for heading-aware Markdown chunking.
#[derive(Debug, Clone, Copy)]
pub struct ChunkingOptions {
    pub target_chars: usize,
    pub max_chars: usize,
    pub max_lines: usize,
    pub overlap_lines: usize,
}

impl Default for ChunkingOptions {
    fn default() -> Self {
        Self {
            target_chars: DEFAULT_TARGET_CHUNK_CHARS,
            max_chars: DEFAULT_MAX_CHUNK_CHARS,
            max_lines: DEFAULT_MAX_CHUNK_LINES,
            overlap_lines: DEFAULT_OVERLAP_LINES,
        }
    }
}

/// Split a Markdown note into heading-aware contextual chunks (~250–400 tokens / ~10–25 lines)
/// with exact 1-based `start_line..=end_line` spans and structural prefix:
/// `"{rel_path} | {title} | {heading_path}\n{chunk_text}"`.
///
/// Frontmatter lines (`1..=frontmatter_end_line`) and HTML comment blocks outside code fences
/// are excluded so decoys and YAML boilerplate never pollute dense vectors.
#[must_use]
pub fn chunk_markdown_note(
    rel_path: &str,
    title: &str,
    content: &str,
    frontmatter_end_line: usize,
    outline: &[HeadingSpan],
    opts: ChunkingOptions,
) -> Vec<NoteChunk> {
    let all_lines: Vec<&str> = content.lines().collect();
    if all_lines.is_empty() {
        return Vec::new();
    }

    let heading_start_lines: HashSet<usize> = outline.iter().map(|h| h.start_line).collect();
    let target_chars = opts.target_chars.max(120);
    let max_chars = opts.max_chars.max(target_chars);
    let max_lines = opts.max_lines.max(4);
    let overlap_lines = opts.overlap_lines.min(max_lines / 2);

    let mut chunks: Vec<NoteChunk> = Vec::new();
    let mut cur_lines: Vec<(usize, Cow<'_, str>)> = Vec::new();
    let mut cur_chars: usize = 0;
    let mut cur_heading_path: Option<String> = None;

    let mut in_html_comment = false;
    let mut active_fence: Option<(u8, usize)> = None;

    let flush_chunk = |chunks: &mut Vec<NoteChunk>,
                       cur_lines: &mut Vec<(usize, Cow<'_, str>)>,
                       cur_chars: &mut usize,
                       heading_path: &Option<String>,
                       keep_overlap: bool| {
        // Trim leading and trailing blank lines from the emitted span so line bounds are tight.
        let first_non_blank = cur_lines.iter().position(|(_, l)| !l.trim().is_empty());
        let last_non_blank = cur_lines.iter().rposition(|(_, l)| !l.trim().is_empty());
        if let (Some(lo), Some(hi)) = (first_non_blank, last_non_blank) {
            let slice = &cur_lines[lo..=hi];
            let start_line = slice.first().map_or(1, |(ln, _)| *ln) as u32;
            let end_line = slice.last().map_or(start_line as usize, |(ln, _)| *ln) as u32;
            let body = slice.iter().map(|(_, l)| l.as_ref()).collect::<Vec<_>>().join("\n");
            if !body.trim().is_empty() {
                chunks.push(build_note_chunk(
                    rel_path,
                    title,
                    start_line,
                    end_line,
                    heading_path.clone(),
                    &body,
                ));
            }
        }

        if keep_overlap && overlap_lines > 0 && cur_lines.len() > 1 {
            // Keep strictly fewer trailing non-blank lines than the flushed chunk contained,
            // and cap retained overlap size so wide lines cannot duplicate chunks or blow past `max_chars`.
            let non_blank_count = cur_lines.iter().filter(|(_, l)| !l.trim().is_empty()).count();
            let max_keep = overlap_lines.min(non_blank_count.saturating_sub(1));
            let max_overlap_chars = (max_chars / 3).max(1);
            let mut kept: Vec<(usize, Cow<'_, str>)> = Vec::with_capacity(max_keep);
            let mut kept_chars = 0usize;
            if max_keep > 0 {
                for (ln, line) in cur_lines.iter().rev() {
                    if !line.trim().is_empty() {
                        let line_cost = line.chars().count() + 1;
                        if kept_chars + line_cost > max_overlap_chars {
                            break;
                        }
                        kept.push((*ln, line.clone()));
                        kept_chars += line_cost;
                        if kept.len() >= max_keep {
                            break;
                        }
                    }
                }
            }
            kept.reverse();
            *cur_chars = kept_chars;
            *cur_lines = kept;
        } else {
            cur_lines.clear();
            *cur_chars = 0;
        }
    };

    for (idx, raw_line) in all_lines.iter().enumerate() {
        let line_no = idx + 1;
        if line_no <= frontmatter_end_line {
            continue;
        }

        let trimmed = raw_line.trim();
        let mut flush_after_line = false;

        // Track fenced code blocks and HTML comments outside code fences:
        // check active fence first, then active HTML comment before opening a new fence
        // so fenced markers inside HTML comments cannot hijack fence state.
        let effective_line: Cow<'_, str> = if let Some((f_char, f_len)) = active_fence {
            if let Some((c, len, only_fence)) = parse_fence_run(trimmed)
                && c == f_char
                && len >= f_len
                && only_fence
            {
                active_fence = None;
            }
            Cow::Borrowed(*raw_line)
        } else if in_html_comment {
            let cleaned = strip_html_comments_line(raw_line, &mut in_html_comment);
            if cleaned.trim().is_empty() {
                continue;
            }
            if in_html_comment {
                flush_after_line = true;
            } else if let Some((c, len, _)) = parse_fence_run(cleaned.trim()) {
                active_fence = Some((c, len));
            }
            cleaned
        } else if let Some((c, len, _)) = parse_fence_run(trimmed) {
            active_fence = Some((c, len));
            Cow::Borrowed(*raw_line)
        } else if raw_line.contains("<!--") {
            let cleaned = strip_html_comments_line(raw_line, &mut in_html_comment);
            if cleaned.trim().is_empty() {
                // Never straddle an HTML comment block across a single chunk span.
                if !cur_lines.is_empty() {
                    flush_chunk(&mut chunks, &mut cur_lines, &mut cur_chars, &cur_heading_path, false);
                }
                continue;
            }
            if in_html_comment {
                flush_after_line = true;
            }
            cleaned
        } else {
            Cow::Borrowed(*raw_line)
        };

        let in_code_fence = active_fence.is_some();
        let eff_trimmed = effective_line.trim();

        let is_heading = !in_code_fence
            && (heading_start_lines.contains(&line_no)
                || (eff_trimmed.starts_with('#') && eff_trimmed.trim_start_matches('#').starts_with(' ')));

        if is_heading {
            // Never straddle a heading boundary.
            if !cur_lines.is_empty() {
                flush_chunk(&mut chunks, &mut cur_lines, &mut cur_chars, &cur_heading_path, false);
            }
            cur_heading_path = heading_path_for_line(outline, line_no).or_else(|| Some(eff_trimmed.to_owned()));
        } else if cur_lines.is_empty() {
            cur_heading_path = heading_path_for_line(outline, line_no);
        }

        if eff_trimmed.is_empty() {
            if cur_chars >= target_chars {
                flush_chunk(&mut chunks, &mut cur_lines, &mut cur_chars, &cur_heading_path, false);
            } else if !cur_lines.is_empty() {
                cur_lines.push((line_no, effective_line));
            }
            continue;
        }

        let line_chars = effective_line.chars().count();

        // Single unwrapped paragraph line exceeding `max_chars` (common in long book haystacks):
        // flush any buffered lines first, then split the long line cleanly on UTF-8 boundaries
        // while keeping exact `start_line = end_line = line_no`.
        if line_chars > max_chars {
            if !cur_lines.is_empty() {
                flush_chunk(&mut chunks, &mut cur_lines, &mut cur_chars, &cur_heading_path, false);
            }
            let hp = heading_path_for_line(outline, line_no).or_else(|| cur_heading_path.clone());
            for segment in split_long_line(&effective_line, target_chars, max_chars, LONG_LINE_OVERLAP_CHARS) {
                chunks.push(build_note_chunk(
                    rel_path,
                    title,
                    line_no as u32,
                    line_no as u32,
                    hp.clone(),
                    segment,
                ));
            }
            continue;
        }

        let would_exceed_chars = !cur_lines.is_empty() && (cur_chars + line_chars + 1 > max_chars);
        let would_exceed_lines = !cur_lines.is_empty() && (cur_lines.len() >= max_lines);
        if would_exceed_chars || would_exceed_lines {
            flush_chunk(&mut chunks, &mut cur_lines, &mut cur_chars, &cur_heading_path, true);
            if cur_lines.is_empty() {
                cur_heading_path = heading_path_for_line(outline, line_no).or(cur_heading_path);
            }
        }

        cur_lines.push((line_no, effective_line));
        cur_chars += line_chars + 1;

        if flush_after_line {
            flush_chunk(&mut chunks, &mut cur_lines, &mut cur_chars, &cur_heading_path, false);
        }
    }

    if !cur_lines.is_empty() {
        flush_chunk(&mut chunks, &mut cur_lines, &mut cur_chars, &cur_heading_path, false);
    }

    // Ensure a title-only or very short note still gets one chunk if it has body or title text.
    if chunks.is_empty() && !title.trim().is_empty() {
        let start = (frontmatter_end_line + 1).min(all_lines.len()).max(1) as u32;
        chunks.push(build_note_chunk(rel_path, title, start, start, None, title));
    }

    chunks
}

fn build_note_chunk(
    rel_path: &str,
    title: &str,
    start_line: u32,
    end_line: u32,
    heading_path: Option<String>,
    chunk_text: &str,
) -> NoteChunk {
    let contextual_text = match heading_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(hp) => format!("{rel_path} | {title} | {hp}\n{chunk_text}"),
        None => format!("{rel_path} | {title}\n{chunk_text}"),
    };
    let chunk_blake3 = *blake3::hash(contextual_text.as_bytes()).as_bytes();
    NoteChunk {
        start_line,
        end_line,
        heading_path,
        contextual_text,
        chunk_blake3,
    }
}

fn heading_path_for_line(outline: &[HeadingSpan], line_no: usize) -> Option<String> {
    let mut stack: Vec<&HeadingSpan> = Vec::new();
    for h in outline {
        if h.start_line > line_no {
            break;
        }
        if line_no <= h.end_line {
            while stack.last().is_some_and(|prev| prev.level >= h.level) {
                stack.pop();
            }
            stack.push(h);
        }
    }
    if stack.is_empty() {
        return None;
    }
    let parts: Vec<String> = stack
        .into_iter()
        .map(|h| {
            let hashes = "#".repeat(usize::from(h.level.clamp(1, 6)));
            format!("{hashes} {}", h.text)
        })
        .collect();
    Some(parts.join(" > "))
}

fn strip_html_comments_line<'a>(line: &'a str, in_comment: &mut bool) -> Cow<'a, str> {
    if !*in_comment && !line.contains("<!--") {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while !rest.is_empty() {
        if *in_comment {
            if let Some(close_pos) = rest.find("-->") {
                *in_comment = false;
                rest = &rest[close_pos + 3..];
            } else {
                break;
            }
        } else if let Some(open_pos) = rest.find("<!--") {
            out.push_str(&rest[..open_pos]);
            *in_comment = true;
            rest = &rest[open_pos + 4..];
        } else {
            out.push_str(rest);
            break;
        }
    }
    Cow::Owned(out)
}

fn parse_fence_run(trimmed: &str) -> Option<(u8, usize, bool)> {
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed.bytes().take_while(|&b| b == first).count();
    if count < 3 {
        return None;
    }
    let rest = trimmed[count..].trim();
    // CommonMark: backtick fence info strings cannot contain backticks.
    if first == b'`' && rest.contains('`') {
        return None;
    }
    Some((first, count, rest.is_empty()))
}

/// Split an unwrapped long line into UTF-8-safe segments preferring sentence/whitespace boundaries
/// with a small character overlap so needles near split points remain intact.
fn split_long_line(line: &str, target_chars: usize, max_chars: usize, overlap_chars: usize) -> Vec<&str> {
    let char_offsets: Vec<usize> = line.char_indices().map(|(i, _)| i).collect();
    let total_chars = char_offsets.len();
    if total_chars <= max_chars {
        return vec![line];
    }

    let mut segments = Vec::new();
    let mut start_ci = 0usize;
    let overlap = overlap_chars.min(target_chars / 3);

    while start_ci < total_chars {
        let hard_end_ci = (start_ci + max_chars).min(total_chars);
        let end_ci = if hard_end_ci == total_chars {
            total_chars
        } else {
            let min_break_ci = (start_ci + target_chars / 2).min(hard_end_ci);
            find_clean_split_char_index(line, &char_offsets, min_break_ci, hard_end_ci)
        };

        let byte_start = char_offsets[start_ci];
        let byte_end = if end_ci < total_chars {
            char_offsets[end_ci]
        } else {
            line.len()
        };
        let seg = line[byte_start..byte_end].trim();
        if !seg.is_empty() {
            segments.push(seg);
        }

        if end_ci >= total_chars {
            break;
        }
        let next_start = end_ci.saturating_sub(overlap);
        start_ci = if next_start <= start_ci { end_ci } else { next_start };
    }

    segments
}

fn find_clean_split_char_index(line: &str, char_offsets: &[usize], min_ci: usize, max_ci: usize) -> usize {
    // Prefer sentence punctuation boundary (`. `, `! `, `? `, `。`, `！`, `？`) in the upper half.
    for ci in (min_ci..max_ci).rev() {
        let ch = line[char_offsets[ci]..].chars().next().unwrap_or(' ');
        if matches!(ch, '。' | '！' | '？' | ';' | '；') {
            return (ci + 1).min(max_ci);
        }
        if matches!(ch, '.' | '!' | '?')
            && ci + 1 < char_offsets.len()
            && line[char_offsets[ci + 1]..]
                .chars()
                .next()
                .is_some_and(char::is_whitespace)
        {
            return (ci + 1).min(max_ci);
        }
    }
    // Otherwise prefer any whitespace boundary.
    for ci in (min_ci..max_ci).rev() {
        let ch = line[char_offsets[ci]..].chars().next().unwrap_or('a');
        if ch.is_whitespace() {
            return ci.max(min_ci);
        }
    }
    max_ci
}

/// Content-addressed, strictly vector-only local disk cache (`~/.cache/kb-rag-agent/vectors/<model_hash>.bin`).
///
/// Keyed strictly by `(model_id, dims, chunk_blake3)` storing ONLY scalar `i8` quantized vectors
/// and their `f32` scale. **ZERO note paths, titles, headings, or chunk text are ever persisted.**
#[derive(Debug, Clone)]
pub struct VectorDiskCache {
    model_id_hash: [u8; 32],
    dims: usize,
    entries: HashMap<[u8; 32], QuantizedVector>,
}

impl VectorDiskCache {
    #[must_use]
    pub fn new(model_id: &str, dims: usize) -> Self {
        Self {
            model_id_hash: model_id_blake3(model_id),
            dims,
            entries: HashMap::new(),
        }
    }

    #[must_use]
    pub fn dims(&self) -> usize {
        self.dims
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn get(&self, chunk_blake3: &[u8; 32]) -> Option<&QuantizedVector> {
        self.entries.get(chunk_blake3)
    }

    pub fn insert(&mut self, chunk_blake3: [u8; 32], vec: QuantizedVector) {
        if self.dims == 0 {
            self.dims = vec.values.len();
        }
        if vec.values.len() == self.dims && self.dims > 0 {
            self.entries.insert(chunk_blake3, vec);
        }
    }

    /// Evict cached vectors whose `chunk_blake3` is no longer present in the live indexed vault.
    pub fn retain_live_hashes(&mut self, live: &HashSet<[u8; 32]>) -> usize {
        let before = self.entries.len();
        self.entries.retain(|h, _| live.contains(h));
        before.saturating_sub(self.entries.len())
    }

    /// Deterministic cache file path `<cache_dir>/<16-hex-model-hash>.bin`.
    #[must_use]
    pub fn cache_file_path(cache_dir: &Path, model_id: &str) -> PathBuf {
        let hash = model_id_blake3(model_id);
        let hex_prefix = hex::encode(&hash[..8]);
        cache_dir.join(format!("{hex_prefix}.bin"))
    }

    /// Load and integrity-verify a vector-only cache file for `model_id`.
    /// Returns `None` if missing, corrupt, checksum-invalid, or mismatched.
    #[must_use]
    pub fn load(cache_dir: &Path, model_id: &str) -> Option<Self> {
        let path = Self::cache_file_path(cache_dir, model_id);
        let bytes = std::fs::read(&path).ok()?;
        Self::decode(&bytes, model_id).ok()
    }

    /// Atomically write the vector-only cache file with `0700` dir / `0600` file permissions on Unix.
    pub fn save_atomic(&self, cache_dir: &Path, model_id: &str) -> Result<PathBuf> {
        if self.dims == 0 {
            bail!("cannot save vector cache with dims == 0");
        }
        let expected_hash = model_id_blake3(model_id);
        if expected_hash != self.model_id_hash {
            bail!("vector cache model_id mismatch");
        }

        std::fs::create_dir_all(cache_dir)
            .with_context(|| format!("failed to create vector cache directory {}", cache_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(cache_dir, std::fs::Permissions::from_mode(0o700));
        }

        let payload = self.encode();
        let target_path = Self::cache_file_path(cache_dir, model_id);
        let file_name = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vectors.bin");
        let seq = CACHE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = cache_dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> Result<()> {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&tmp_path)
                    .with_context(|| format!("failed to create temp vector cache {}", tmp_path.display()))?
            };

            #[cfg(not(unix))]
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)
                .with_context(|| format!("failed to create temp vector cache {}", tmp_path.display()))?;

            file.write_all(&payload)
                .with_context(|| format!("failed to write temp vector cache {}", tmp_path.display()))?;
            file.sync_all()
                .with_context(|| format!("failed to sync temp vector cache {}", tmp_path.display()))?;
            drop(file);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("failed to chmod 0600 {}", tmp_path.display()))?;
            }

            std::fs::rename(&tmp_path, &target_path)
                .with_context(|| format!("failed to replace vector cache {}", target_path.display()))?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        write_result?;
        Ok(target_path)
    }

    fn encode(&self) -> Vec<u8> {
        let entry_size = 32 + 4 + self.dims;
        let header_size = 4 + 4 + 32 + 4 + 4;
        let total = header_size + self.entries.len() * entry_size + 32;
        let mut buf = Vec::with_capacity(total);

        buf.extend_from_slice(VECTOR_CACHE_MAGIC);
        buf.extend_from_slice(&VECTOR_CACHE_VERSION.to_le_bytes());
        buf.extend_from_slice(&self.model_id_hash);
        buf.extend_from_slice(&(self.dims as u32).to_le_bytes());
        buf.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());

        // Deterministic sort order by hash for reproducible files.
        let mut keys: Vec<[u8; 32]> = self.entries.keys().copied().collect();
        keys.sort_unstable();
        for key in keys {
            let qv = &self.entries[&key];
            buf.extend_from_slice(&key);
            buf.extend_from_slice(&qv.scale.to_le_bytes());
            for &b in &qv.values {
                buf.push(b as u8);
            }
        }

        let digest = blake3::hash(&buf);
        buf.extend_from_slice(digest.as_bytes());
        buf
    }

    fn decode(bytes: &[u8], expected_model_id: &str) -> Result<Self> {
        const HEADER_LEN: usize = 4 + 4 + 32 + 4 + 4;
        if bytes.len() < HEADER_LEN + 32 {
            bail!("vector cache truncated");
        }
        let (body, checksum_slice) = bytes.split_at(bytes.len() - 32);
        let actual_digest = blake3::hash(body);
        if actual_digest.as_bytes() != checksum_slice {
            bail!("vector cache checksum mismatch");
        }

        if &body[0..4] != VECTOR_CACHE_MAGIC {
            bail!("vector cache magic mismatch");
        }
        let version = u32::from_le_bytes(body[4..8].try_into().expect("4 bytes"));
        if version != VECTOR_CACHE_VERSION {
            bail!("unsupported vector cache version {version}");
        }
        let mut model_id_hash = [0u8; 32];
        model_id_hash.copy_from_slice(&body[8..40]);
        if model_id_hash != model_id_blake3(expected_model_id) {
            bail!("vector cache model hash mismatch");
        }
        let dims = u32::from_le_bytes(body[40..44].try_into().expect("4 bytes")) as usize;
        if dims == 0 || dims > MAX_EMBEDDING_DIMS {
            bail!("invalid vector cache dims {dims}");
        }
        let count = u32::from_le_bytes(body[44..48].try_into().expect("4 bytes")) as usize;
        let entry_size = 32usize
            .checked_add(4)
            .and_then(|v| v.checked_add(dims))
            .context("vector cache entry size overflow")?;
        let expected_body_len = HEADER_LEN
            .checked_add(count.checked_mul(entry_size).context("vector cache size overflow")?)
            .context("vector cache length overflow")?;
        if body.len() != expected_body_len {
            bail!(
                "vector cache body length mismatch: expected {expected_body_len}, got {}",
                body.len()
            );
        }

        let mut entries = HashMap::with_capacity(count);
        let mut cursor = HEADER_LEN;
        for _ in 0..count {
            let mut key = [0u8; 32];
            key.copy_from_slice(&body[cursor..cursor + 32]);
            cursor += 32;
            let scale = f32::from_le_bytes(body[cursor..cursor + 4].try_into().expect("4 bytes"));
            cursor += 4;
            if !scale.is_finite() || scale < 0.0 {
                bail!("vector cache contains invalid scale {scale}");
            }
            let values: Vec<i8> = body[cursor..cursor + dims].iter().map(|&b| b as i8).collect();
            cursor += dims;
            entries.insert(key, QuantizedVector { scale, values });
        }

        Ok(Self {
            model_id_hash,
            dims,
            entries,
        })
    }
}

#[must_use]
pub fn model_id_blake3(model_id: &str) -> [u8; 32] {
    *blake3::hash(model_id.trim().as_bytes()).as_bytes()
}

/// Deterministic in-process test provider for unit and integration tests.
///
/// Supports explicit substring-to-vector concept mappings (for testing zero-lexical-overlap
/// semantic matches like `"Helsinki"` <-> `"Kiasma museum"`) and falls back to deterministic
/// normalized character-trigram hashing.
#[derive(Debug, Clone)]
pub struct MockEmbeddingProvider {
    model: String,
    dims: usize,
    concept_rules: Arc<Vec<(String, Vec<f32>)>>,
    fail_with: Option<String>,
}

impl MockEmbeddingProvider {
    #[must_use]
    pub fn new(model: impl Into<String>, dims: usize) -> Self {
        Self {
            model: model.into(),
            dims: dims.max(4),
            concept_rules: Arc::new(Vec::new()),
            fail_with: None,
        }
    }

    /// Map any input containing `needle` (case-insensitive) to add `vector` into its embedding.
    #[must_use]
    pub fn with_concept_rules(mut self, rules: Vec<(String, Vec<f32>)>) -> Self {
        self.concept_rules = Arc::new(rules);
        self
    }

    /// Force every `embed_batch` call to fail with `message` (for testing graceful BM25 fallback).
    #[must_use]
    pub fn failing(model: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            dims: 8,
            concept_rules: Arc::new(Vec::new()),
            fail_with: Some(message.into()),
        }
    }

    fn embed_text(&self, text: &str) -> Vec<f32> {
        let lower = text.to_ascii_lowercase();
        let mut vec = vec![0.0_f32; self.dims];
        let mut matched_rule = false;

        for (needle, rule_vec) in self.concept_rules.iter() {
            if lower.contains(&needle.to_ascii_lowercase()) {
                matched_rule = true;
                for (dst, &src) in vec.iter_mut().zip(rule_vec.iter()) {
                    *dst += src;
                }
            }
        }

        if !matched_rule {
            // Deterministic hashed bag-of-trigrams so unrelated texts stay near-orthogonal.
            let chars: Vec<char> = lower.chars().collect();
            if chars.len() >= 3 {
                for win in chars.windows(3) {
                    let s: String = win.iter().collect();
                    let h = blake3::hash(s.as_bytes());
                    let b = h.as_bytes();
                    let idx = usize::from(u16::from_le_bytes([b[0], b[1]])) % self.dims;
                    let sign = if b[2] & 1 == 0 { 1.0_f32 } else { -1.0_f32 };
                    vec[idx] += sign;
                }
            } else {
                let h = blake3::hash(lower.as_bytes());
                let idx = usize::from(h.as_bytes()[0]) % self.dims;
                vec[idx] = 1.0;
            }
        }

        if l2_normalize_in_place(&mut vec).is_err() {
            vec[0] = 1.0;
        }
        vec
    }
}

impl EmbeddingProvider for MockEmbeddingProvider {
    fn model_id(&self) -> &str {
        &self.model
    }

    fn dims(&self) -> Option<usize> {
        Some(self.dims)
    }

    fn embed_batch<'a>(&'a self, inputs: &'a [String]) -> BoxFuture<'a, Result<Vec<Vec<f32>>>> {
        Box::pin(async move {
            if let Some(ref err) = self.fail_with {
                bail!("{err}");
            }
            Ok(inputs.iter().map(|s| self.embed_text(s)).collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kb_vault::parse_markdown;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kb_embeddings_test_{label}_{}_{}",
            std::process::id(),
            jiff::Timestamp::now().as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn scalar_i8_quantization_preserves_cosine_similarity_within_tight_error() {
        let dims = 512;
        let mut a = Vec::with_capacity(dims);
        let mut b = Vec::with_capacity(dims);
        for i in 0..dims {
            let x = ((i as f32) * 0.137).sin();
            let y = ((i as f32) * 0.137 + 0.45).sin();
            a.push(x);
            b.push(y);
        }
        l2_normalize_in_place(&mut a).unwrap();
        l2_normalize_in_place(&mut b).unwrap();

        let exact_cos: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
        let q_b = quantize_unit_vector(&b);
        let approx_cos = dot_f32_i8(&a, &q_b.values, q_b.scale);

        assert!(
            (exact_cos - approx_cos).abs() < 0.005,
            "expected i8 cosine error < 0.005, got exact={exact_cos:.6}, approx={approx_cos:.6}"
        );
        // Self-similarity stays ~1.0.
        let q_a = quantize_unit_vector(&a);
        let self_cos = dot_f32_i8(&a, &q_a.values, q_a.scale);
        assert!(self_cos > 0.995, "expected self-cosine > 0.995, got {self_cos}");
    }

    #[test]
    fn heading_aware_chunker_tracks_exact_line_spans_prefixes_and_skips_comments() {
        let content = "\
---
title: Nordic Travel Log
tags: [travel]
---
# Nordic Travel Log

Intro paragraph about winter itineraries.

<!-- SECRET_COMMENT_DECOY should never enter chunks -->

## Museums

Alex visited Kiasma contemporary art museum on Friday afternoon.
It had a striking curved zinc roof.

## Cafes

Elena drank cardamom coffee near the harbor.
";
        let parsed = parse_markdown("journal/nordic.md", content);
        let chunks = chunk_markdown_note(
            "journal/nordic.md",
            &parsed.title,
            &parsed.normalized_markdown,
            parsed.frontmatter_end_line,
            &parsed.outline,
            ChunkingOptions::default(),
        );

        assert!(
            chunks.len() >= 3,
            "expected at least 3 heading-separated chunks, got {}",
            chunks.len()
        );
        assert!(
            chunks
                .iter()
                .all(|c| !c.contextual_text.contains("SECRET_COMMENT_DECOY")),
            "HTML comments must never appear in chunk contextual text"
        );
        let museum_chunk = chunks
            .iter()
            .find(|c| c.contextual_text.contains("Kiasma"))
            .expect("museum chunk");
        assert!(
            museum_chunk
                .contextual_text
                .starts_with("journal/nordic.md | Nordic Travel Log | # Nordic Travel Log > ## Museums\n"),
            "unexpected contextual prefix: {}",
            museum_chunk.contextual_text
        );
        assert_eq!(museum_chunk.start_line, 11);
        assert_eq!(museum_chunk.end_line, 14);
        assert_eq!(
            museum_chunk.heading_path.as_deref(),
            Some("# Nordic Travel Log > ## Museums")
        );
    }

    #[test]
    fn chunker_splits_long_unwrapped_utf8_line_preserving_exact_line_number() {
        let sentence = "这是一段很长的中文测试文本用于验证长行切分不会在多字节边界崩溃。";
        let long_line = sentence.repeat(80);
        let content = format!("# Long Book\n\n{long_line}\n");
        let parsed = parse_markdown("books/long.md", &content);
        let chunks = chunk_markdown_note(
            "books/long.md",
            &parsed.title,
            &parsed.normalized_markdown,
            parsed.frontmatter_end_line,
            &parsed.outline,
            ChunkingOptions {
                target_chars: 300,
                max_chars: 420,
                max_lines: 20,
                overlap_lines: 2,
            },
        );
        let line3_chunks: Vec<_> = chunks.iter().filter(|c| c.start_line == 3 && c.end_line == 3).collect();
        assert!(
            line3_chunks.len() >= 4,
            "expected long single line to be split into multiple sub-chunks on line 3, got {}",
            line3_chunks.len()
        );
    }

    #[test]
    fn vector_disk_cache_roundtrips_with_0600_perms_and_zero_plaintext_leakage() {
        let dir = make_temp_dir("disk_cache");
        let mut cache = VectorDiskCache::new("bge-m3", 8);
        let secret_note_path = "private/SUPER_SECRET_CANARY_PATH.md";
        let secret_chunk_text = "ULTRA_CONFIDENTIAL_CHUNK_BODY_CANARY_98765";
        let hash = *blake3::hash(format!("{secret_note_path}\n{secret_chunk_text}").as_bytes()).as_bytes();
        let mut vec = vec![0.1, -0.2, 0.3, 0.4, -0.5, 0.6, -0.7, 0.8];
        l2_normalize_in_place(&mut vec).unwrap();
        let qv = quantize_unit_vector(&vec);
        cache.insert(hash, qv.clone());

        let saved_path = cache.save_atomic(&dir, "bge-m3").expect("save vector cache");

        // Verify raw cache bytes contain ZERO note path or body text!
        let raw_bytes = std::fs::read(&saved_path).expect("read raw cache bytes");
        let raw_lossy = String::from_utf8_lossy(&raw_bytes);
        assert!(
            !raw_lossy.contains("SUPER_SECRET_CANARY_PATH") && !raw_lossy.contains("ULTRA_CONFIDENTIAL_CHUNK_BODY"),
            "vector cache MUST NEVER persist any note path or chunk text"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&saved_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "vector cache file must have 0600 permissions");
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "vector cache dir must have 0700 permissions");
        }

        let loaded = VectorDiskCache::load(&dir, "bge-m3").expect("load vector cache");
        assert_eq!(loaded.dims(), 8);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get(&hash), Some(&qv));

        // Different model_id must not load the cache file.
        assert!(VectorDiskCache::load(&dir, "other-model").is_none());

        // Corrupted checksum must be rejected cleanly.
        let mut corrupted = raw_bytes;
        corrupted[10] ^= 0xff;
        std::fs::write(&saved_path, corrupted).unwrap();
        assert!(VectorDiskCache::load(&dir, "bge-m3").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn http_embedding_provider_supports_openai_batching_and_ollama_native_embed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. OpenAI-compatible `/v1/embeddings` mock testing batching (batch_size=2 for 3 inputs),
        //    Bearer auth header, out-of-order `index` sorting, and L2 normalization.
        let openai_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind openai mock");
        let openai_addr = openai_listener.local_addr().unwrap();
        let auth_seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let auth_seen_srv = Arc::clone(&auth_seen);

        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = openai_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if let Some(auth_line) = req_str
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                {
                    auth_seen_srv.lock().unwrap().push(auth_line.trim().to_owned());
                }
                let body_start = req_str.find("\r\n\r\n").map(|i| i + 4).unwrap_or(req_str.len());
                let req_json: Value = serde_json::from_str(&req_str[body_start..]).unwrap_or(json!({}));
                let inputs = req_json["input"].as_array().cloned().unwrap_or_default();
                let resp_body = if inputs.len() == 2 {
                    // Return out-of-order indices to verify index sorting + non-unit vectors for L2 norm.
                    json!({
                        "data": [
                            { "index": 1, "embedding": [0.0, 3.0, 4.0, 0.0] },
                            { "index": 0, "embedding": [3.0, 4.0, 0.0, 0.0] }
                        ]
                    })
                    .to_string()
                } else {
                    json!({
                        "data": [
                            { "index": 0, "embedding": [0.0, 0.0, 3.0, 4.0] }
                        ]
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let provider = HttpEmbeddingProvider::new(&AgentEmbeddingsConfig {
            provider: "custom".to_owned(),
            base_url: format!("http://{openai_addr}/v1"),
            model: "test-embed".to_owned(),
            api_key: "sk-test-embed-secret".to_owned(),
            min_cosine: None,
            prefix_mode: None,
            idle_unload_secs: None,
        })
        .expect("build openai http provider")
        .with_batch_size(2);
        assert_eq!(provider.dims(), None);

        let vecs = provider
            .embed_batch(&["a".to_owned(), "b".to_owned(), "c".to_owned()])
            .await
            .expect("embed_batch succeeds");
        assert_eq!(vecs.len(), 3);
        assert_eq!(provider.dims(), Some(4));
        assert!((vecs[0][0] - 0.6).abs() < 1e-5 && (vecs[0][1] - 0.8).abs() < 1e-5);
        assert!((vecs[1][1] - 0.6).abs() < 1e-5 && (vecs[1][2] - 0.8).abs() < 1e-5);
        assert!((vecs[2][2] - 0.6).abs() < 1e-5 && (vecs[2][3] - 0.8).abs() < 1e-5);
        assert_eq!(auth_seen.lock().unwrap().len(), 2);
        assert!(
            auth_seen
                .lock()
                .unwrap()
                .iter()
                .all(|h| h.contains("Bearer sk-test-embed-secret"))
        );

        // 2. Ollama native `/api/embed` mock.
        let ollama_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ollama mock");
        let ollama_addr = ollama_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = ollama_listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp_body = json!({
                    "model": "bge-m3",
                    "embeddings": [[0.0, 5.0, 0.0, 0.0]]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let ollama = HttpEmbeddingProvider::new(&AgentEmbeddingsConfig {
            provider: "ollama".to_owned(),
            base_url: format!("http://{ollama_addr}/api/embed"),
            model: "bge-m3".to_owned(),
            api_key: String::new(),
            min_cosine: None,
            prefix_mode: None,
            idle_unload_secs: None,
        })
        .expect("build ollama native provider");
        let one = ollama.embed_one("hello world").await.expect("ollama embed_one");
        assert_eq!(one, vec![0.0, 1.0, 0.0, 0.0]);
    }

    #[test]
    fn chunker_strips_inline_comments_handles_backtick_spans_and_caps_overlap() {
        let md = "\
# Intro
Visible prefix <!-- inline decoy --> visible suffix.
<!--
```rust
commented code decoy
```
-->
Line with ```inline_code``` span on one line.
# Second Section
<!-- full line decoy -->
Real body after inline code span.
";
        let chunks = chunk_markdown_note("doc.md", "Doc", md, 0, &[], ChunkingOptions::default());
        let joined: String = chunks.iter().map(|c| c.contextual_text.as_str()).collect();
        assert!(joined.contains("Visible prefix  visible suffix."));
        assert!(!joined.contains("inline decoy"));
        assert!(!joined.contains("commented code decoy"));
        assert!(!joined.contains("full line decoy"));
        assert!(joined.contains("Real body after inline code span."));
        assert!(
            chunks
                .iter()
                .any(|c| c.heading_path.as_deref() == Some("# Second Section")),
            "inline triple-backtick code span must not swallow subsequent heading"
        );

        // Two wide lines under max_chars=240 with overlap_lines=2 must not duplicate or exceed overlap cap.
        let wide_a = "A".repeat(110);
        let wide_b = "B".repeat(110);
        let wide_c = "C".repeat(110);
        let wide_md = format!("{wide_a}\n{wide_b}\n{wide_c}\n");
        let wide_chunks = chunk_markdown_note(
            "wide.md",
            "Wide",
            &wide_md,
            0,
            &[],
            ChunkingOptions {
                target_chars: 180,
                max_chars: 240,
                max_lines: 6,
                overlap_lines: 2,
            },
        );
        assert_eq!(wide_chunks.len(), 2);
        assert_eq!((wide_chunks[0].start_line, wide_chunks[0].end_line), (1, 2));
        assert_eq!((wide_chunks[1].start_line, wide_chunks[1].end_line), (3, 3));
    }

    #[test]
    fn e5_model_id_detection_and_default_min_cosine_family_boundaries() {
        for e5_model in [
            "intfloat/multilingual-e5-small",
            "multilingual-e5-base",
            "e5-large-v2",
            "e5-mistral-7b-instruct",
            "INTFLOAT/E5_LARGE",
            "hf.co/intfloat/multilingual-e5-small:q8_0",
            "e5",
            "custom.e5.small",
            "local e5 embed",
        ] {
            assert!(is_e5_model_id(e5_model), "expected E5 match for '{e5_model}'");
            assert_eq!(
                default_min_cosine_for_model(e5_model),
                E5_DEFAULT_EMBEDDINGS_MIN_COSINE,
                "expected 0.78 default min_cosine for '{e5_model}'"
            );
        }

        for non_e5_model in [
            "bge-m3",
            "bge-base-en-v1.5",
            "BAAI/bge-base-en-v1.5",
            "nomic-embed-text",
            "text-embedding-3-small",
            "model-fe5a",
            "fe5",
            "e500",
            "qwen3-embedding:0.6b",
            "",
        ] {
            assert!(!is_e5_model_id(non_e5_model), "expected non-E5 for '{non_e5_model}'");
            assert_eq!(
                default_min_cosine_for_model(non_e5_model),
                DEFAULT_EMBEDDINGS_MIN_COSINE,
                "expected 0.42 default min_cosine for '{non_e5_model}'"
            );
        }
    }

    #[test]
    fn e5_prefix_formatting_idempotency_and_cache_key_isolation() {
        assert_eq!(
            resolve_embedding_prefix_mode("intfloat/multilingual-e5-small", EmbeddingPrefixMode::Auto),
            ResolvedEmbeddingPrefixMode::E5
        );
        assert_eq!(
            resolve_embedding_prefix_mode("BAAI/bge-base-en-v1.5", EmbeddingPrefixMode::Auto),
            ResolvedEmbeddingPrefixMode::None
        );
        assert_eq!(
            resolve_embedding_prefix_mode("BAAI/bge-base-en-v1.5", EmbeddingPrefixMode::E5),
            ResolvedEmbeddingPrefixMode::E5
        );
        assert_eq!(
            resolve_embedding_prefix_mode("intfloat/multilingual-e5-small", EmbeddingPrefixMode::None),
            ResolvedEmbeddingPrefixMode::None
        );

        // E5 query & passage prefixing and idempotency.
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::E5,
                EmbeddingInputKind::Query,
                "refund policy"
            ),
            "query: refund policy"
        );
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::E5,
                EmbeddingInputKind::Query,
                "query: refund policy"
            ),
            "query: refund policy"
        );
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::E5,
                EmbeddingInputKind::Query,
                "Query: refund policy"
            ),
            "Query: refund policy"
        );
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::E5,
                EmbeddingInputKind::Query,
                "  query: refund policy"
            ),
            "  query: refund policy"
        );
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::E5,
                EmbeddingInputKind::Query,
                "query:nospace"
            ),
            "query: query:nospace"
        );
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::E5,
                EmbeddingInputKind::Passage,
                "notes/a.md | Title\nBody"
            ),
            "passage: notes/a.md | Title\nBody"
        );
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::E5,
                EmbeddingInputKind::Passage,
                "passage: notes/a.md | Title\nBody"
            ),
            "passage: notes/a.md | Title\nBody"
        );
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::E5,
                EmbeddingInputKind::Passage,
                "Passage: already prefixed"
            ),
            "Passage: already prefixed"
        );

        // Non-E5 leaves inputs untouched.
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::None,
                EmbeddingInputKind::Query,
                "refund policy"
            ),
            "refund policy"
        );
        assert_eq!(
            format_embedding_input(
                ResolvedEmbeddingPrefixMode::None,
                EmbeddingInputKind::Passage,
                "notes/a.md | Title\nBody"
            ),
            "notes/a.md | Title\nBody"
        );

        // Cache key preserves exact legacy key when unprefixed and isolates E5-prefixed vectors.
        assert_eq!(
            vector_cache_key_for_model("bge-m3", ResolvedEmbeddingPrefixMode::None),
            "bge-m3"
        );
        let legacy_e5_key =
            vector_cache_key_for_model("intfloat/multilingual-e5-small", ResolvedEmbeddingPrefixMode::None);
        let prefixed_e5_key =
            vector_cache_key_for_model("intfloat/multilingual-e5-small", ResolvedEmbeddingPrefixMode::E5);
        assert_eq!(legacy_e5_key, "intfloat/multilingual-e5-small");
        assert_eq!(prefixed_e5_key, "intfloat/multilingual-e5-small|prefix=e5");
        assert_ne!(model_id_blake3(&legacy_e5_key), model_id_blake3(&prefixed_e5_key));

        let dir = make_temp_dir("e5_cache_key_isolation");
        let mut legacy_cache = VectorDiskCache::new(&legacy_e5_key, 4);
        let hash = *blake3::hash(b"chunk-1").as_bytes();
        legacy_cache.insert(hash, quantize_unit_vector(&[1.0, 0.0, 0.0, 0.0]));
        legacy_cache
            .save_atomic(&dir, &legacy_e5_key)
            .expect("save legacy cache");

        assert!(VectorDiskCache::load(&dir, &legacy_e5_key).is_some());
        assert!(
            VectorDiskCache::load(&dir, &prefixed_e5_key).is_none(),
            "E5-prefixed cache key must NOT load pre-prefix legacy cache"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn http_embedding_provider_applies_e5_prefixes_and_leaves_bge_unchanged() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock embed server");
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
        let captured_srv = Arc::clone(&captured);

        let srv = tokio::spawn(async move {
            for _ in 0..9 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end: Option<usize> = None;
                let mut content_len: usize = 0;
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let end = pos + 4;
                        let headers = String::from_utf8_lossy(&raw[..end]);
                        content_len = headers
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())?
                            })
                            .unwrap_or(0);
                        header_end = Some(end);
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                let body_start = header_end.unwrap_or(raw.len());
                let body_end = (body_start + content_len).min(raw.len());
                let req_json: Value = serde_json::from_slice(&raw[body_start..body_end]).unwrap_or(json!({}));
                let inputs: Vec<String> = req_json["input"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect())
                    .unwrap_or_default();
                let count = inputs.len();
                captured_srv.lock().unwrap().push(inputs);
                let data: Vec<Value> = (0..count)
                    .map(|idx| json!({ "index": idx, "embedding": [1.0, 0.0, 0.0, 0.0] }))
                    .collect();
                let resp_body = json!({ "data": data }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let base_url = format!("http://{addr}/v1");

        // 1. E5 model in Auto mode: automatic passage/query prefixing (idempotent) + distinct cache_key.
        let e5_auto = HttpEmbeddingProvider::new(&AgentEmbeddingsConfig {
            provider: "custom".to_owned(),
            base_url: base_url.clone(),
            model: "intfloat/multilingual-e5-small".to_owned(),
            api_key: String::new(),
            min_cosine: None,
            prefix_mode: None,
            idle_unload_secs: None,
        })
        .expect("build e5 auto provider");
        assert_eq!(e5_auto.resolved_prefix_mode(), ResolvedEmbeddingPrefixMode::E5);
        assert_eq!(e5_auto.cache_key(), "intfloat/multilingual-e5-small|prefix=e5");
        e5_auto
            .embed_passages(&[
                "notes/kiasma.md | Art\nMuseum body".to_owned(),
                "passage: already prefixed".to_owned(),
            ])
            .await
            .expect("e5 embed_passages");
        e5_auto.embed_query("Helsinki museum").await.expect("e5 embed_query");
        e5_auto
            .embed_one("query: already prefixed query")
            .await
            .expect("e5 embed_one");

        // 2. E5 model with explicit `prefix_mode: None`: raw unprefixed inputs + raw cache_key.
        let e5_none = HttpEmbeddingProvider::new(&AgentEmbeddingsConfig {
            provider: "custom".to_owned(),
            base_url: base_url.clone(),
            model: "intfloat/multilingual-e5-small".to_owned(),
            api_key: String::new(),
            min_cosine: None,
            prefix_mode: Some(EmbeddingPrefixMode::None),
            idle_unload_secs: None,
        })
        .expect("build e5 none provider");
        assert_eq!(e5_none.resolved_prefix_mode(), ResolvedEmbeddingPrefixMode::None);
        assert_eq!(e5_none.cache_key(), "intfloat/multilingual-e5-small");
        e5_none
            .embed_passages(&["raw chunk".to_owned()])
            .await
            .expect("e5 none embed_passages");
        e5_none.embed_query("raw query").await.expect("e5 none embed_query");

        // 3. BGE model in Auto mode: zero behavioral change.
        let bge_auto = HttpEmbeddingProvider::new(&AgentEmbeddingsConfig {
            provider: "ollama".to_owned(),
            base_url: base_url.clone(),
            model: "BAAI/bge-base-en-v1.5".to_owned(),
            api_key: String::new(),
            min_cosine: None,
            prefix_mode: None,
            idle_unload_secs: None,
        })
        .expect("build bge auto provider");
        assert_eq!(bge_auto.resolved_prefix_mode(), ResolvedEmbeddingPrefixMode::None);
        assert_eq!(bge_auto.cache_key(), "BAAI/bge-base-en-v1.5");
        bge_auto
            .embed_passages(&["bge chunk".to_owned()])
            .await
            .expect("bge embed_passages");
        bge_auto.embed_query("bge query").await.expect("bge embed_query");

        // 4. Non-E5 model with explicit `prefix_mode: E5`: forces E5 prefixes + distinct cache_key.
        let bge_forced = HttpEmbeddingProvider::new(&AgentEmbeddingsConfig {
            provider: "custom".to_owned(),
            base_url,
            model: "BAAI/bge-base-en-v1.5".to_owned(),
            api_key: String::new(),
            min_cosine: None,
            prefix_mode: Some(EmbeddingPrefixMode::E5),
            idle_unload_secs: None,
        })
        .expect("build bge forced e5 provider");
        assert_eq!(bge_forced.resolved_prefix_mode(), ResolvedEmbeddingPrefixMode::E5);
        assert_eq!(bge_forced.cache_key(), "BAAI/bge-base-en-v1.5|prefix=e5");
        bge_forced
            .embed_passages(&["forced chunk".to_owned()])
            .await
            .expect("forced embed_passages");
        bge_forced
            .embed_query("forced query")
            .await
            .expect("forced embed_query");

        let _ = srv.await;
        let batches = captured.lock().unwrap().clone();
        assert_eq!(batches.len(), 9);
        assert_eq!(
            batches[0],
            vec![
                "passage: notes/kiasma.md | Art\nMuseum body".to_owned(),
                "passage: already prefixed".to_owned(),
            ]
        );
        assert_eq!(batches[1], vec!["query: Helsinki museum".to_owned()]);
        assert_eq!(batches[2], vec!["query: already prefixed query".to_owned()]);
        assert_eq!(batches[3], vec!["raw chunk".to_owned()]);
        assert_eq!(batches[4], vec!["raw query".to_owned()]);
        assert_eq!(batches[5], vec!["bge chunk".to_owned()]);
        assert_eq!(batches[6], vec!["bge query".to_owned()]);
        assert_eq!(batches[7], vec!["passage: forced chunk".to_owned()]);
        assert_eq!(batches[8], vec!["query: forced query".to_owned()]);
    }
}
