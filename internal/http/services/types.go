package services

import (
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"

	"github.com/ahmedbaig/dashboard-auth/authkit/tokens"
	"github.com/ahmedbaig/dashboard-auth/internal/session"
	dash "github.com/ahmedbaig/dashboard-db-handler/types/dashboard"
	"github.com/ahmedbaig/go-backend-db"
	"github.com/ahmedbaig/go-backend-types"
)

type AuthOptions struct {
	AccessTTL    time.Duration
	RefreshGrace time.Duration
	Argon2       Argon2
	Now          func() time.Time
}

type AuthService struct {
	users   *UsersService
	store   *session.Store
	lockout *session.Lockout
	signer  *tokens.Signer
	o       AuthOptions
	dummy   string
	now     func() time.Time
}

type issued struct {
	Access     string    `json:"access"`
	AccessExp  time.Time `json:"accessExp"`
	Refresh    string    `json:"refresh"`
	RefreshExp time.Time `json:"refreshExp"`
}

type Argon2 struct {
	Memory  uint32
	Time    uint32
	Threads uint8
}

type SessionsService struct {
	store *session.Store
}

type Account struct {
	User     types.User
	Disabled bool
}

type UsersOptions struct {
	MinPasswordLength int
	Argon2            Argon2
	Bootstrap         bool
}

type UsersService struct {
	c        *db.Client
	users    *db.Service[dash.User]
	creds    *db.Service[dash.PasswordCredential]
	roles    *db.Service[dash.UserRole]
	features *db.Service[dash.UserFeature]
	idents   *db.Service[dash.AuthIdentity]
	keys     *db.Service[dash.AuthPasskey]
	sessions *SessionsService
	o        UsersOptions
}

type MicrosoftOptions struct {
	Enabled      bool
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Authority    string
	Issuer       string
	Prefix       string
	HTTPClient   *http.Client
}

type MicrosoftService struct {
	auth     *AuthService
	users    *UsersService
	rdb      redis.UniversalClient
	o        MicrosoftOptions
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

type oidcState struct {
	Verifier string `json:"verifier"`
	Nonce    string `json:"nonce"`
	ReturnTo string `json:"returnTo"`
}

type microsoftClaims struct {
	Subject           string `json:"sub"`
	Email             string `json:"email"`
	PreferredUsername string `json:"preferred_username"`
	Nonce             string `json:"nonce"`
	TenantID          string `json:"tid"`
}

type PasskeyOptions struct {
	Enabled bool
	RPID    string
	RPName  string
	Origins []string
	Prefix  string
}

type PasskeysService struct {
	auth    *AuthService
	users   *UsersService
	rdb     redis.UniversalClient
	o       PasskeyOptions
	wa      *webauthn.WebAuthn
	keys    *db.Service[dash.AuthPasskey]
	handles *db.Service[dash.AuthWebauthnHandle]
	now     func() time.Time
}

type passkeyUser struct {
	handle []byte
	user   types.User
	creds  []webauthn.Credential
}
