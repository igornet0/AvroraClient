use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("io: {0}")]
    Io(String),
    #[error("invite: {0}")]
    Invite(String),
    #[error("connection: {0}")]
    Connection(String),
    #[error("auth: {0}")]
    Auth(String),
    #[error("local server: {0}")]
    Local(String),
    #[error("{0}")]
    Other(String),
}

impl CoreError {
    pub fn io(e: impl ToString) -> Self {
        Self::Io(e.to_string())
    }
}
