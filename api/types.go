package api

import (
	"time"

	"github.com/ahmedbaig/go-backend-types"
	"github.com/ahmedbaig/go-backend-types/client"
)

type Tokens struct {
	AccessToken      string `json:"accessToken"`
	AccessExpiresIn  int64  `json:"accessExpiresIn"`
	RefreshToken     string `json:"refreshToken"`
	RefreshExpiresIn int64  `json:"refreshExpiresIn"`
}

type Session struct {
	SID        string    `json:"sid"`
	Device     string    `json:"device"`
	Browser    string    `json:"browser"`
	IP         string    `json:"ip"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	Current    bool      `json:"current"`
}

type PastSession struct {
	Device    string    `json:"device"`
	Browser   string    `json:"browser"`
	IP        string    `json:"ip"`
	CreatedAt time.Time `json:"createdAt"`
	EndedAt   time.Time `json:"endedAt"`
	Reason    string    `json:"reason"`
}

type LoginRequest struct {
	Email    string `json:"email" validate:"required,email,max=254"`
	Password string `json:"password" validate:"required,max=1024"`
}

type LoginResponse struct {
	User    types.User `json:"user"`
	Session Session    `json:"session"`
	Tokens  Tokens     `json:"tokens"`
}

type RefreshRequest struct {
	RefreshToken string `json:"refreshToken" validate:"required,max=512"`
}

type RefreshResponse struct {
	User   types.User `json:"user"`
	Tokens Tokens     `json:"tokens"`
}

type LogoutRequest struct {
	RefreshToken string `json:"refreshToken,omitempty" validate:"max=512"`
}

type SessionResponse struct {
	User    types.User `json:"user"`
	Session Session    `json:"session"`
}

type ListSessionsResponse struct {
	Sessions []Session     `json:"sessions"`
	History  []PastSession `json:"history"`
}

type RevokeSessionRequest struct {
	SID string `path:"sid" json:"-" validate:"required,max=64"`
}

type RevokeOthersResponse struct {
	Revoked int `json:"revoked"`
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"currentPassword" validate:"required,max=1024"`
	NewPassword     string `json:"newPassword" validate:"required,max=1024"`
}

type CreateUserRequest struct {
	Email    string   `json:"email" validate:"required,email,max=254"`
	Name     string   `json:"name" validate:"max=200"`
	Password string   `json:"password" validate:"required,max=1024"`
	Roles    []string `json:"roles" validate:"max=50,dive,min=1,max=64"`
	Features []string `json:"features" validate:"max=200,dive,min=1,max=64"`
}

type UserResponse struct {
	User types.User `json:"user"`
}

type SetUserAccessRequest struct {
	UserID   int64    `path:"userId" json:"-" validate:"required,min=1"`
	Roles    []string `json:"roles" validate:"max=50,dive,min=1,max=64"`
	Features []string `json:"features" validate:"max=200,dive,min=1,max=64"`
}

type SetUserAccessResponse struct {
	User            types.User `json:"user"`
	SessionsUpdated int        `json:"sessionsUpdated"`
}

type Identity struct {
	ID         int64      `json:"id"`
	Provider   string     `json:"provider"`
	Email      string     `json:"email"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
}

type ListIdentitiesResponse struct {
	Identities []Identity `json:"identities"`
}

type IDRequest struct {
	ID int64 `path:"id" json:"-" validate:"required,min=1"`
}

type MicrosoftStart struct {
	AuthorizeURL string `json:"authorizeUrl"`
}

type MicrosoftLogin struct {
	LoginResponse
	ReturnTo string `json:"returnTo"`
}

type Passkey struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
}

type PasskeyOptions struct {
	Options map[string]any `json:"options"`
}

type FinishPasskeyRegistrationRequest struct {
	Name       string         `json:"name" validate:"max=64"`
	Credential map[string]any `json:"credential" validate:"required"`
}

type PasskeyResponse struct {
	Passkey Passkey `json:"passkey"`
}

type BeginPasskeyLoginResponse struct {
	FlowID  string         `json:"flowId"`
	Options map[string]any `json:"options"`
}

type FinishPasskeyLoginRequest struct {
	FlowID     string         `json:"flowId" validate:"required,max=128"`
	Credential map[string]any `json:"credential" validate:"required"`
}

type ListPasskeysResponse struct {
	Passkeys []Passkey `json:"passkeys"`
}

type RenamePasskeyRequest struct {
	ID   int64  `path:"id" json:"-" validate:"required,min=1"`
	Name string `json:"name" validate:"required,max=64"`
}

type UserDetail struct {
	User        types.User `json:"user"`
	Disabled    bool       `json:"disabled"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastLoginAt *time.Time `json:"lastLoginAt,omitempty"`
}

type ListUsersRequest struct {
	Query    string `query:"query" json:"-" validate:"max=254"`
	Page     int    `query:"page" json:"-" validate:"min=0,max=100000"`
	PageSize int    `query:"pageSize" json:"-" validate:"min=0,max=100"`
}

type ListUsersResponse struct {
	Users    []UserDetail `json:"users"`
	Total    int64        `json:"total"`
	Page     int          `json:"page"`
	PageSize int          `json:"pageSize"`
}

type UserIDRequest struct {
	UserID int64 `path:"userId" json:"-" validate:"required,min=1"`
}

type GetUserResponse struct {
	User         UserDetail `json:"user"`
	LiveSessions int        `json:"liveSessions"`
	Passkeys     int        `json:"passkeys"`
	Identities   []Identity `json:"identities"`
}

type SetUserDisabledRequest struct {
	UserID   int64 `path:"userId" json:"-" validate:"required,min=1"`
	Disabled bool  `json:"disabled"`
}

type SetUserDisabledResponse struct {
	User            UserDetail `json:"user"`
	SessionsRevoked int        `json:"sessionsRevoked"`
}

type ListUserSessionsResponse struct {
	Sessions []Session `json:"sessions"`
}

type InfoResponse struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Environment string `json:"environment"`
	Status      string `json:"status"`
}

type Client struct {
	c *client.Client
}
