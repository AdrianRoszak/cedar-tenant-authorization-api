use serde::Serialize;

#[derive(Debug, Serialize, Clone)]
pub struct Invoice {
    pub id: String,
    pub tenant_id: String,
    pub owner: String,
    pub amount: u64,
    pub status: InvoiceStatus,
}

#[derive(Debug, Serialize, Clone)]
pub enum InvoiceStatus {
    Draft,
    Pending,
    Approved,
    Archived,
}

