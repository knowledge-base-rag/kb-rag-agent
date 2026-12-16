/// Maximum allowed size of a single Markdown note (5 MB).
pub const MAX_MARKDOWN_BYTES: usize = 5 * 1024 * 1024;

/// Maximum allowed payload size for a single `_staging/` draft proposal (1 MiB).
pub const MAX_STAGING_DRAFT_BYTES: usize = 1024 * 1024;

/// Maximum allowed size of a single binary/media attachment (10 MB).
pub const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;

/// Maximum allowed compressed size of an uploaded ZIP archive (50 MB).
pub const MAX_ZIP_COMPRESSED_BYTES: usize = 50 * 1024 * 1024;

/// Maximum allowed total uncompressed bytes across all entries in a ZIP archive (200 MB).
pub const MAX_ZIP_UNCOMPRESSED_BYTES: usize = 200 * 1024 * 1024;

/// Maximum allowed file count inside a single ZIP archive.
pub const MAX_ZIP_FILE_COUNT: usize = 10_000;

/// Maximum allowed fraction of active files deleted in a single sync before triggering the circuit breaker.
pub const MASS_DELETE_THRESHOLD_RATIO: f64 = 0.50;

/// Minimum number of active files required for the mass-deletion circuit breaker to engage.
pub const MASS_DELETE_MIN_ACTIVE: usize = 20;

/// Retention period for agent traces in days.
pub const TRACE_TTL_DAYS: i64 = 30;

/// Grace period for tombstoned files before permanent purge, in days.
pub const TOMBSTONE_GRACE_DAYS: i64 = 7;

/// Prefix for issued intranet agent bearer tokens.
pub const AGENT_TOKEN_PREFIX: &str = "kbr_live_";

/// Prefix for user-issued Personal Access Tokens (PATs).
pub const API_PAT_PREFIX: &str = "kbr_pat_";

/// Prefix for OAuth 2.1 access tokens.
pub const OAUTH_ACCESS_TOKEN_PREFIX: &str = "kbr_oat_";

/// Prefix for OAuth 2.1 single-use rotating refresh tokens.
pub const OAUTH_REFRESH_TOKEN_PREFIX: &str = "kbr_ort_";

/// Prefix for short-lived single-use OAuth 2.1 authorization codes.
pub const OAUTH_AUTH_CODE_PREFIX: &str = "kbr_oac_";

/// Prefix for dynamically registered OAuth 2.1 client identifiers.
pub const OAUTH_CLIENT_ID_PREFIX: &str = "kbr_cid_";

/// Display-only prefix length stored for API/OAuth tokens (`kbr_pat_xxxx` = 12 chars).
pub const API_TOKEN_DISPLAY_PREFIX_LEN: usize = 12;
