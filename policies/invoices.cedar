@id("cross-tenant")
forbid (principal, action, resource)
when { principal.tenant_id != resource.tenant_id };

@id("suspended-user")
forbid (principal, action, resource)
when { principal.suspended };

@id("owner-draft-access")
permit (
  principal,
  action in [ExpenseApproval::Action::"read", ExpenseApproval::Action::"edit"],
  resource
)
when { resource.owner == principal && resource.status == "draft" };

@id("manager-finance-approval")
permit (
  principal,
  action == ExpenseApproval::Action::"approve",
  resource
)
when
{
  resource.status == "pending" &&
  (principal.role == "Manager" || principal.role == "Finance") &&
  (resource.amount <= 5000 || context.mfa_verified)
};

@id("no-self-approval")
forbid (
  principal,
  action == ExpenseApproval::Action::"approve",
  resource
)
when { resource.owner == principal };
