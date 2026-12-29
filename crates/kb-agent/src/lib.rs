pub mod adaptation;
pub mod cli_query;
pub mod client;
pub mod codex_oauth;
pub mod config;
pub mod embeddings;
pub mod ingest;
pub mod llm_relay;
pub mod local_embed;
pub mod local_index;
pub mod mcp;
pub mod query;
pub mod runtime;
pub mod scanner;
pub mod service;
pub mod setup;
pub mod staging;
pub mod tunnel_client;
pub mod updater;

/// Ensures the process-wide `rustls` crypto provider (`ring`) is installed before constructing
/// any `reqwest::Client` built with `rustls-no-provider`. Safe to call multiple times and
/// matches `kb-rag` (avoiding `aws-lc-sys` C/CMake build dependencies across platforms).
pub fn ensure_rustls_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        #[allow(deprecated)] // Match kb-rag's ring provider (avoids aws-lc-sys C/CMake builds).
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}
