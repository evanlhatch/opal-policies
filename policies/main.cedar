// Main Cedar authorization policies for wtf.gg infrastructure
// These policies integrate with Zitadel JWT claims for authentication
// and define authorization rules for accessing resources

// Policy 1: Allow wtf.gg and worlds.org users to access all resources
permit (
    principal,
    action,
    resource
)
when {
    principal.email.endsWith("@wtf.gg") || 
    principal.email.endsWith("@worlds.org")
};

// Policy 2: Admin users have full access
permit (
    principal,
    action,
    resource
)
when {
    principal.roles.contains("admin")
};

// Policy 3: Service access for monitoring/observability
permit (
    principal,
    action == Action::"read",
    resource in Service::"umami"
)
when {
    principal.email.endsWith("@wtf.gg") ||
    principal.email.endsWith("@worlds.org")
};

// Policy 4: Restrict write access to admins only
permit (
    principal,
    action in [Action::"write", Action::"delete", Action::"modify"],
    resource
)
when {
    principal.roles.contains("admin")
};

// Policy 5: Allow read-only for regular users
permit (
    principal,
    action == Action::"read",
    resource
)
when {
    principal.email.endsWith("@wtf.gg") ||
    principal.email.endsWith("@worlds.org")
};

// Policy 6: Deny all external access by default
forbid (
    principal,
    action,
    resource
)
unless {
    principal.email.endsWith("@wtf.gg") ||
    principal.email.endsWith("@worlds.org") ||
    principal.roles.contains("admin")
};
