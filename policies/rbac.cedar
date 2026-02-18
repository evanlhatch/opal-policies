// Role-Based Access Control (RBAC) policies
// Maps Zitadel roles to Cedar permissions

// Admin role definition
// Admins can perform any action on any resource
permit (
    principal,
    action,
    resource
)
when {
    principal.roles.contains("admin") ||
    principal.roles.contains("owner")
};

// Developer role - can read and write code, but not delete infrastructure
permit (
    principal,
    action in [Action::"read", Action::"write"],
    resource in [Service::"formbricks", Service::"umami"]
)
when {
    principal.roles.contains("developer")
};

// Viewer role - read-only access to all services
permit (
    principal,
    action == Action::"read",
    resource
)
when {
    principal.roles.contains("viewer")
};

// Service account access - for automated systems
permit (
    principal,
    action,
    resource
)
when {
    principal.type == "service_account" &&
    principal.email.endsWith("@wtf.gg")
};

// Organization-based access
// Members of the wtf.gg organization
permit (
    principal,
    action,
    resource
)
when {
    principal.organization == "wtf.gg" &&
    (principal.email.endsWith("@wtf.gg") || principal.email.endsWith("@worlds.org"))
};
