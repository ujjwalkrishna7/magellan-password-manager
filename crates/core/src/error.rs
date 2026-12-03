use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// Deliberately vague: never reveal which factor was wrong.
    #[error("incorrect username, master password or Secret Key")]
    Auth,
    #[error("vault file is corrupted or has been tampered with")]
    Corrupt,
    #[error("unsupported vault format version {0}")]
    Version(u32),
    #[error("this file belongs to a different vault")]
    WrongVault,
    /// The other copy was re-keyed (master password / Secret Key changed on another device).
    /// It can only be read after the user enters the new credentials.
    #[error("the master password or Secret Key was changed on another device; enter the new credentials to continue syncing")]
    CredentialsChanged,
    #[error("invalid Secret Key (check for typos)")]
    BadSecretKey,
    #[error("item not found")]
    NotFound,
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("import failed: {0}")]
    Import(String),
    #[error("cryptographic failure")]
    Crypto,
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
