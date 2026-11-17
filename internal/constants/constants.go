package constants

import "time"

const (
	Name       = "dashboard-auth"
	SharedName = "dashboard-services"
	IssuerAuth = "dashboard-auth"
	IssuerEdge = "dashboard-edge"
)

const (
	EnvLocalhost  = "localhost"
	EnvTesting    = "testing"
	EnvStaging    = "staging"
	EnvProduction = "production"
)

const (
	BearerPrefix        = "Bearer "
	HeaderAuthorization = "Authorization"
)

const (
	MDRefreshToken = "x-refresh-token"
	MDClientIP     = "x-client-ip"
	MDUserAgent    = "x-user-agent"
)

const (
	EventRevoked = "session.revoked"
	EventChanged = "session.changed"
	EventChannel = "auth.events"
)

const (
	ReasonSignedOut = "signed-out"
	ReasonRevoked   = "revoked"
	ReasonReuse     = "refresh-reuse"
	ReasonDisabled  = "disabled"
	ReasonPassword  = "password-changed"
)

const (
	KeySession     = "session:"
	KeyRevoked     = "revoked:"
	KeyUser        = "user:"
	KeyGrace       = "grace:"
	KeyLoginFail   = "login:fail:"
	KeyUserSession = ":sessions"
	KeyUserHistory = ":history"
	KeyOIDCState   = "oidc:"
	KeyPasskeyReg  = "passkey:register:"
	KeyPasskeyAuth = "passkey:login:"
)

const (
	ProviderMicrosoft       = "microsoft"
	MicrosoftAuthority      = "https://login.microsoftonline.com/consumers"
	MicrosoftConsumerTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	MicrosoftIssuer         = "https://login.microsoftonline.com/" + MicrosoftConsumerTenant + "/v2.0"
	MicrosoftAuthorizePath  = "/oauth2/v2.0/authorize"
	MicrosoftTokenPath      = "/oauth2/v2.0/token"
	MicrosoftKeysPath       = "/discovery/v2.0/keys"
	OIDCStateTTL            = 10 * time.Minute
	OIDCTimeout             = 15 * time.Second
)

const (
	PasskeyChallengeTTL = 5 * time.Minute
	PasskeyHandleBytes  = 32
	PasskeyNameMax      = 64
	PasskeyDefaultName  = "Passkey"
)

const (
	UsersPageSize    = 25
	UsersPageSizeMax = 100
)

const (
	MethodPassword  = "password"
	MethodMicrosoft = "microsoft"
	MethodPasskey   = "passkey"
)

const (
	ProbeDBHandler = "db-handler"
	ProbeRedis     = "redis"
)

const (
	Argon2SaltLen = 16
	Argon2KeyLen  = 32
)

const (
	RedisPingTimeout    = 5 * time.Second
	RotateRetries       = 5
	CapabilitiesJob     = "db-capabilities"
	CapabilitiesJitter  = 30 * time.Second
	CapabilitiesTimeout = 10 * time.Second
)
