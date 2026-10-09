use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::domain::DomainError;

#[derive(Serialize)]
pub struct ErrorBody {
    pub error: String,
}

pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    pub fn from_domain(err: DomainError) -> Self {
        match err {
            DomainError::BadRequest(m) => Self {
                status: StatusCode::BAD_REQUEST,
                message: m,
            },
            DomainError::NotFound(m) => Self {
                status: StatusCode::NOT_FOUND,
                message: m,
            },
            DomainError::Conflict(m) => Self {
                status: StatusCode::CONFLICT,
                message: m,
            },
            DomainError::Storage(m) => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: m,
            },
        }
    }
}

impl From<DomainError> for ApiError {
    fn from(value: DomainError) -> Self {
        Self::from_domain(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}
