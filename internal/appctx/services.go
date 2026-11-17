package appctx

import (
	"github.com/ahmedbaig/dashboard-auth/authkit/tokens"
	"github.com/ahmedbaig/dashboard-auth/internal/config"
	"github.com/ahmedbaig/dashboard-auth/internal/http/services"
	"github.com/ahmedbaig/dashboard-auth/internal/session"
	"github.com/ahmedbaig/go-backend-db"
	"github.com/redis/go-redis/v9"
)

func newServices(c config.Config, dbc *db.Client, rdb redis.UniversalClient, store *session.Store, signer *tokens.Signer) (Services, error) {
	a := c.App
	sessions := services.NewSessionsService(store)
	users := services.NewUsersService(dbc, sessions, services.UsersOptions{MinPasswordLength: a.MinPasswordLength, Bootstrap: a.Bootstrap})
	lockout := session.NewLockout(rdb, c.Shared.Redis.Prefix, a.Login.MaxFailures, a.Login.Lockout.Std())
	auth, err := services.NewAuthService(users, store, lockout, signer, services.AuthOptions{
		AccessTTL:    a.AccessTTL.Std(),
		RefreshGrace: a.RefreshGrace.Std(),
	})
	if err != nil {
		return Services{}, err
	}
	p := c.Shared.Redis.Prefix
	ms := a.Microsoft
	microsoft := services.NewMicrosoftService(auth, users, rdb, services.MicrosoftOptions{
		Enabled: ms.Enabled, ClientID: ms.ClientID, ClientSecret: ms.ClientSecret, RedirectURL: ms.RedirectURL,
		Authority: ms.Authority, Issuer: ms.Issuer, Prefix: p,
	})
	pk := a.Passkeys
	passkeys, err := services.NewPasskeysService(auth, users, rdb, dbc, services.PasskeyOptions{
		Enabled: pk.Enabled, RPID: pk.RPID, RPName: pk.RPName, Origins: pk.Origins, Prefix: p,
	})
	return Services{Auth: auth, Sessions: sessions, Users: users, Microsoft: microsoft, Passkeys: passkeys}, err
}
