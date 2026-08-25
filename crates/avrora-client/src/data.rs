use avrora_proto::{ControlMsg, DataRequest, DataResponse, ProtoError};

use crate::transport::LiveConn;

pub struct DataClient {
    conn: LiveConn,
    control_session: String,
    runtime_session: String,
}

impl DataClient {
    pub fn bind(conn: LiveConn, control_session: impl Into<String>) -> Self {
        Self {
            conn,
            control_session: control_session.into(),
            runtime_session: String::new(),
        }
    }

    pub fn runtime_session(&self) -> &str {
        &self.runtime_session
    }

    pub async fn request(&mut self, request: DataRequest) -> Result<DataResponse, ProtoError> {
        match self
            .conn
            .request(ControlMsg::Data {
                session: self.control_session.clone(),
                runtime_session: self.runtime_session.clone(),
                request,
            })
            .await?
        {
            ControlMsg::DataOk { response } => Ok(response),
            ControlMsg::DataError {
                code,
                message,
                retry_at_ms,
                event_id,
                sequence,
            } => Err(ProtoError::Protocol(format!(
                "{code}: {message} retry_at_ms={retry_at_ms:?} event_id={event_id:?} sequence={sequence:?}"
            ))),
            ControlMsg::Error { message } => Err(ProtoError::Protocol(message)),
            other => Err(ProtoError::Protocol(format!("unexpected {other:?}"))),
        }
    }

    pub async fn open_admin_session(&mut self) -> Result<String, ProtoError> {
        match self.request(DataRequest::OpenAdminSession).await? {
            DataResponse::Session { runtime_session } => {
                self.runtime_session = runtime_session.clone();
                Ok(runtime_session)
            }
            other => Err(ProtoError::Protocol(format!("unexpected {other:?}"))),
        }
    }

    pub async fn open_user_session(
        &mut self,
        user_id: &str,
        device_id: Option<&str>,
    ) -> Result<String, ProtoError> {
        match self
            .request(DataRequest::OpenUserSession {
                user_id: user_id.into(),
                device_id: device_id.map(str::to_string),
            })
            .await?
        {
            DataResponse::Session { runtime_session } => {
                self.runtime_session = runtime_session.clone();
                Ok(runtime_session)
            }
            other => Err(ProtoError::Protocol(format!("unexpected {other:?}"))),
        }
    }

    pub async fn put_path(
        &mut self,
        path: &str,
        payload: &[u8],
        producer_id: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<DataResponse, ProtoError> {
        self.request(DataRequest::PutPath {
            path: path.into(),
            payload: payload.to_vec(),
            producer_id: producer_id.map(str::to_string),
            idempotency_key: idempotency_key.map(str::to_string),
        })
        .await
    }

    pub async fn consume(&mut self, subscription_id: &str) -> Result<DataResponse, ProtoError> {
        self.request(DataRequest::Consume {
            subscription_id: subscription_id.into(),
        })
        .await
    }

    pub async fn ack(
        &mut self,
        subscription_id: &str,
        delivery_id: &str,
    ) -> Result<DataResponse, ProtoError> {
        self.request(DataRequest::Ack {
            subscription_id: subscription_id.into(),
            delivery_id: delivery_id.into(),
        })
        .await
    }

    pub async fn create_subscription(
        &mut self,
        stream_id: &str,
        consumer_id: Option<&str>,
    ) -> Result<DataResponse, ProtoError> {
        self.request(DataRequest::CreateSubscription {
            stream_id: stream_id.into(),
            consumer_id: consumer_id.map(str::to_string),
        })
        .await
    }

    pub async fn consumer_lag(
        &mut self,
        subscription_id: &str,
    ) -> Result<DataResponse, ProtoError> {
        self.request(DataRequest::ConsumerLag {
            subscription_id: subscription_id.into(),
        })
        .await
    }

    pub async fn set_retry_immediate(&mut self, subscription_id: &str) -> Result<(), ProtoError> {
        self.request(DataRequest::SetRetryPolicy {
            subscription_id: subscription_id.into(),
            max_attempts: 32,
            initial_backoff_ms: 0,
            max_backoff_ms: 0,
            multiplier: 2,
        })
        .await?;
        Ok(())
    }

    pub async fn replay(
        &mut self,
        subscription_id: &str,
        from_sequence: u64,
        limit: u32,
    ) -> Result<DataResponse, ProtoError> {
        self.request(DataRequest::Replay {
            subscription_id: subscription_id.into(),
            from_sequence,
            limit,
        })
        .await
    }
}
