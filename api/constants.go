package api

const (
	PathLogin        = "/api/v1/auth/login"
	PathRefresh      = "/api/v1/auth/refresh"
	PathLogout       = "/api/v1/auth/logout"
	PathSession      = "/api/v1/session"
	PathSessions     = "/api/v1/auth/sessions"
	PathSessionByID  = "/api/v1/auth/sessions/{sid}"
	PathRevokeOthers = "/api/v1/auth/sessions/revoke-others"
	PathPassword     = "/api/v1/auth/password"
	PathUsers        = "/api/v1/auth/users"
	PathUserAccess   = "/api/v1/auth/users/{userId}/access"
	PathAdminInfo    = "/api/v1/admin/info"

	PathIdentities        = "/api/v1/auth/identities"
	PathIdentityByID      = "/api/v1/auth/identities/{id}"
	PathPasskeys          = "/api/v1/auth/passkeys"
	PathPasskeyByID       = "/api/v1/auth/passkeys/{id}"
	PathPasskeyRegBegin   = "/api/v1/auth/passkeys/registration/begin"
	PathPasskeyRegFinish  = "/api/v1/auth/passkeys/registration/finish"
	PathPasskeyAuthBegin  = "/api/v1/auth/passkeys/login/begin"
	PathPasskeyAuthFinish = "/api/v1/auth/passkeys/login/finish"
	PathUserByID          = "/api/v1/auth/users/{userId}"
	PathUserDisabled      = "/api/v1/auth/users/{userId}/disabled"
	PathUserSessions      = "/api/v1/auth/users/{userId}/sessions"
	PathUserRevoke        = "/api/v1/auth/users/{userId}/sessions/revoke"

	RoleAdmin = "admin"
)
