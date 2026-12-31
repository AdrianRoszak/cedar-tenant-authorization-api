mod authorization;
mod models;

use axum::{
    Json, Router,
    extract::Path,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};

use models::invoice::{Invoice, InvoiceStatus};
use models::user::{User, UserRole};

use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Clone)]
struct AppState {
    invoices: Arc<RwLock<HashMap<String, Invoice>>>,
    users: Arc<HashMap<String, User>>,
}

#[tokio::main]
async fn main() {
    let mut invoices = HashMap::new();

    invoices.insert(
        "invoice-1".to_string(),
        Invoice {
            id: "invoice-1".to_string(),
            tenant_id: "tenant-a".to_string(),
            owner: "alice".to_string(),
            amount: 1000,
            status: InvoiceStatus::Draft,
        },
    );

    invoices.insert(
        "invoice-2".to_string(),
        Invoice {
            id: "invoice-2".to_string(),
            tenant_id: "tenant-a".to_string(),
            owner: "dave".to_string(),
            amount: 7000,
            status: InvoiceStatus::Pending,
        },
    );

    invoices.insert(
        "invoice-3".to_string(),
        Invoice {
            id: "invoice-3".to_string(),
            tenant_id: "tenant-a".to_string(),
            owner: "alice".to_string(),
            amount: 2500,
            status: InvoiceStatus::Archived,
        },
    );

    let mut users = HashMap::new();
    users.insert(
        "alice".to_string(),
        User {
            id: "alice".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Employee,
            suspended: false,
            department: "Finance".to_string(),
        },
    );

    users.insert(
        "dave".to_string(),
        User {
            id: "dave".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Employee,
            suspended: false,
            department: "Finance".to_string(),
        },
    );

    users.insert(
        "bob".to_string(),
        User {
            id: "bob".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Finance,
            suspended: false,
            department: "Finance".to_string(),
        },
    );

    users.insert(
        "cloe".to_string(),
        User {
            id: "cloe".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Manager,
            suspended: false,
            department: "Finance".to_string(),
        },
    );

    let state = AppState {
        invoices: Arc::new(RwLock::new(invoices)),
        users: Arc::new(users),
    };

    let app = Router::new()
        .route("/health", get(health_check))
        .route("/invoices/{id}", get(get_invoice))
        .route("/invoices/{id}/approve", post(approve_invoice))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .unwrap();

    println!("Server running on http://127.0.0.1:3000");

    axum::serve(listener, app).await.unwrap();
}

async fn health_check() -> &'static str {
    "OK"
}

fn acting_user(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    default_id: &str,
) -> Option<User> {
    let id = headers
        .get("x-user-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or(default_id);

    state.users.get(id).cloned()
}

async fn get_invoice(
    axum::extract::State(state): axum::extract::State<AppState>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let Some(user) = acting_user(&state, &headers, "alice") else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    let invoices = state.invoices.read().await;

    let Some(invoice) = invoices.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let invoice = invoice.clone();

    match authorization::authorize_invoice(&user, &invoice, "read", false) {
        Ok(result) if result.allowed => (StatusCode::OK, Json(invoice)).into_response(),
        Ok(result) => {
            eprintln!(
                "denied read of {} for {}: {:?}",
                invoice.id, user.id, result.reason
            );
            StatusCode::FORBIDDEN.into_response()
        }

        Err(error) => {
            eprintln!("Authorization error: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn approve_invoice(
    axum::extract::State(state): axum::extract::State<AppState>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let Some(user) = acting_user(&state, &headers, "cloe") else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    let mut invoices = state.invoices.write().await;

    let Some(existing) = invoices.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let mut invoice = existing.clone();

    let mfa_verified = headers
        .get("x-mfa-verified")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("true"));

    match authorization::authorize_invoice(&user, &invoice, "approve", mfa_verified) {
        Ok(result) if result.allowed => {
            invoice.status = InvoiceStatus::Approved;
            invoices.insert(id.clone(), invoice.clone());

            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "message": "Invoice approved",
                    "invoice_id": invoice.id,
                    "status": "approved"
                })),
            )
                .into_response()
        }

        Ok(result) => {
            eprintln!(
                "denied approve of {} for {}: {:?}",
                invoice.id, user.id, result.reason
            );
            StatusCode::FORBIDDEN.into_response()
        }

        Err(error) => {
            eprintln!("Authorization error: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
