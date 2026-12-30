#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub tenant_id: String,
    pub role: UserRole,
    pub suspended: bool,
    pub department: String,
}

#[derive(Debug, Clone)]
pub enum UserRole {
    Employee,
    Manager,
    Finance,
}
