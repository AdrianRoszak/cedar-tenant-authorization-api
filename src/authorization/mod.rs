use cedar_policy::PolicySet;
use cedar_policy::{Authorizer, Context, Decision, Entities, Request};
use std::fs;
use std::path::Path;

use crate::models::invoice::{Invoice, InvoiceStatus};
use crate::models::user::{User, UserRole};
use serde_json::json;

pub struct AuthorizationResult {
    pub allowed: bool,
    pub reason: Vec<String>,
}

pub fn load_policies() -> Result<PolicySet, String> {
    let policy_path = Path::new("policies/invoices.cedar");

    let policy_source = fs::read_to_string(policy_path)
        .map_err(|error| format!("Failed to read Cedar policies: {error}"))?;

    policy_source
        .parse::<PolicySet>()
        .map_err(|error| format!("Failed to parse Cedar policies: {error}"))
}

pub fn build_entities(user: &User, invoice: &Invoice) -> Result<Entities, String> {
    let user_role = match user.role {
        UserRole::Employee => "Employee",
        UserRole::Manager => "Manager",
        UserRole::Finance => "Finance",
    };

    let invoice_status = match invoice.status {
        InvoiceStatus::Draft => "draft",
        InvoiceStatus::Pending => "pending",
        InvoiceStatus::Approved => "approved",
        InvoiceStatus::Archived => "archived",
    };

    let entities_json = json!([
        {
            "uid": {
                "type": "ExpenseApproval::User",
                "id": user.id
            },
            "attrs": {
                "tenant_id": user.tenant_id,
                "role": user_role,
                "suspended": user.suspended,
                "department": user.department
            },
            "parents": []
        },
        {
            "uid": {
                "type": "ExpenseApproval::Invoice",
                "id": invoice.id
            },
            "attrs": {
                "tenant_id": invoice.tenant_id,
                "owner": {
                    "__entity": {
                        "type": "ExpenseApproval::User",
                        "id": invoice.owner
                    }
                },
                "amount": invoice.amount,
                "status": invoice_status
            },
            "parents": []
        }
    ]);

    Entities::from_json_value(entities_json, None)
        .map_err(|error| format!("Failed to build Cedar entities: {error}"))
}

fn action_uid(action: &str) -> Result<cedar_policy::EntityUid, String> {
    let action_uid = format!("ExpenseApproval::Action::\"{action}\"");

    action_uid
        .parse()
        .map_err(|error| format!("Invalid Cedar action: {error}"))
}

pub fn build_request(
    user: &User,
    invoice: &Invoice,
    action: &str,
    mfa_verified: bool,
) -> Result<Request, String> {
    use std::str::FromStr;

    let principal = format!("ExpenseApproval::User::\"{}\"", user.id);

    let resource = format!("ExpenseApproval::Invoice::\"{}\"", invoice.id);

    let principal = cedar_policy::EntityUid::from_str(&principal)
        .map_err(|error| format!("Invalid principal UID: {error}"))?;

    let resource = cedar_policy::EntityUid::from_str(&resource)
        .map_err(|error| format!("Invalid resource UID: {error}"))?;

    let action = action_uid(action)?;

    let context = Context::from_json_value(
        json!({
            "mfa_verified": mfa_verified
        }),
        None,
    )
    .map_err(|error| format!("Invalid Cedar context: {error}"))?;

    Request::new(principal, action, resource, context, None)
        .map_err(|error| format!("Failed to build Cedar request: {error}"))
}

pub fn authorize_invoice(
    user: &User,
    invoice: &Invoice,
    action: &str,
    mfa_verified: bool,
) -> Result<AuthorizationResult, String> {
    let policies = load_policies()?;
    let entities = build_entities(user, invoice)?;

    let request = build_request(user, invoice, action, mfa_verified)?;

    Ok(is_authorized(&request, &policies, &entities))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_user() -> User {
        User {
            id: "alice".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Employee,
            suspended: false,
            department: "Finance".to_string(),
        }
    }

    fn test_invoice() -> Invoice {
        Invoice {
            id: "invoice-1".to_string(),
            tenant_id: "tenant-a".to_string(),
            owner: "alice".to_string(),
            amount: 1000,
            status: InvoiceStatus::Draft,
        }
    }

    #[test]
    fn loads_cedar_policies_successfully() {
        let policies = load_policies();

        assert!(policies.is_ok(), "Cedar policies should load successfully");
    }

    #[test]
    fn owner_can_read_own_draft_invoice() {
        let user = test_user();
        let invoice = test_invoice();

        let result = authorize_invoice(&user, &invoice, "read", false);

        assert_eq!(result.unwrap().allowed, true);
    }

    #[test]
    fn cross_tenant_access_is_denied() {
        let user = test_user();
        let mut invoice = test_invoice();

        invoice.tenant_id = "tenant-b".to_string();

        let result = authorize_invoice(&user, &invoice, "read", false);

        assert_eq!(result.unwrap().allowed, false);
    }

    #[test]
    fn suspended_user_is_denied() {
        let mut user = test_user();
        let invoice = test_invoice();

        user.suspended = true;

        let result = authorize_invoice(&user, &invoice, "read", false);

        assert_eq!(result.unwrap().allowed, false);
    }

    #[test]
    fn manager_cannot_approve_invoice_above_limit_without_mfa() {
        let user = User {
            id: "manager-1".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Manager,
            suspended: false,
            department: "Finance".to_string(),
        };

        let mut invoice = test_invoice();
        invoice.amount = 6000;

        let result = authorize_invoice(&user, &invoice, "approve", false);

        assert_eq!(result.unwrap().allowed, false);
    }

    #[test]
    fn manager_cannot_approve_already_approved_invoice() {
        let user = User {
            id: "manager-1".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Manager,
            suspended: false,
            department: "Finance".to_string(),
        };

        let mut invoice = test_invoice();
        invoice.status = InvoiceStatus::Approved;

        let result = authorize_invoice(&user, &invoice, "approve", false);

        assert_eq!(result.unwrap().allowed, false);
    }

    #[test]
    fn manager_can_approve_pending_invoice_above_limit_with_mfa() {
        let user = User {
            id: "manager-1".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Manager,
            suspended: false,
            department: "Finance".to_string(),
        };

        let mut invoice = test_invoice();
        invoice.amount = 7000;
        invoice.status = InvoiceStatus::Pending;

        let result = authorize_invoice(&user, &invoice, "approve", true);

        assert_eq!(result.unwrap().allowed, true);
    }

    #[test]
    fn finance_can_approve_pending_invoice_within_limit() {
        let user = User {
            id: "finance-1".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Finance,
            suspended: false,
            department: "Finance".to_string(),
        };

        let mut invoice = test_invoice();
        invoice.amount = 3000;
        invoice.status = InvoiceStatus::Pending;

        let result = authorize_invoice(&user, &invoice, "approve", false);

        assert_eq!(result.unwrap().allowed, true);
    }

    #[test]
    fn manager_cannot_approve_archived_invoice() {
        let user = User {
            id: "manager-1".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Manager,
            suspended: false,
            department: "Finance".to_string(),
        };

        let mut invoice = test_invoice();
        invoice.status = InvoiceStatus::Archived;

        let result = authorize_invoice(&user, &invoice, "approve", false);

        assert_eq!(result.unwrap().allowed, false);
    }

    #[test]
    fn finance_cannot_approve_own_invoice() {
        let user = User {
            id: "bob".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: UserRole::Finance,
            suspended: false,
            department: "Finance".to_string(),
        };

        let mut invoice = test_invoice();
        invoice.owner = "bob".to_string();
        invoice.status = InvoiceStatus::Pending;

        let result = authorize_invoice(&user, &invoice, "approve", true).unwrap();

        assert_eq!(result.allowed, false);
        assert!(result.reason.contains(&"no-self-approval".to_string()));
    }
}

pub fn is_authorized(
    request: &Request,
    policies: &PolicySet,
    entities: &Entities,
) -> AuthorizationResult {
    let authorizer = Authorizer::new();

    let response = authorizer.is_authorized(request, policies, entities);

    let reason = response
        .diagnostics()
        .reason()
        .map(|policy_id| {
            policies
                .policy(policy_id)
                .and_then(|policy| policy.annotation("id"))
                .map(|name| name.to_string())
                .unwrap_or_else(|| policy_id.to_string())
        })
        .collect();

    AuthorizationResult {
        allowed: response.decision() == Decision::Allow,
        reason,
    }
}
