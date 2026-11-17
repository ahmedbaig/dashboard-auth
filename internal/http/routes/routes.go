package routes

import (
	"github.com/ahmedbaig/dashboard-auth/api"
	"github.com/ahmedbaig/dashboard-auth/internal/appctx"
	"github.com/ahmedbaig/dashboard-auth/internal/http/controllers"
	"github.com/ahmedbaig/dashboard-auth/internal/session"
	"github.com/ahmedbaig/go-backend-http"
)

func Register(app *httpx.App, ctx *appctx.Context) {
	authn := ctx.Sessions.Authenticate(ctx.Keys.Access)
	admin := app.Group("", authn, session.Require(), httpx.RequireRole(api.RoleAdmin))
	admin.Get(api.PathAdminInfo, httpx.HandlerFunc(info(ctx)))

	if !ctx.Config.App.HTTPAPI {
		return
	}
	svc := ctx.Services
	auth := controllers.NewAuth(svc.Auth)
	sess := controllers.NewSessions(svc.Sessions, svc.Users)
	users := controllers.NewUsers(svc.Users)
	keys := controllers.NewPasskeys(svc.Passkeys)
	idents := controllers.NewIdentities(svc.Microsoft)

	public := app.Group("", authn)
	public.Post(api.PathLogin, httpx.HandlerFunc(auth.Login))
	public.Post(api.PathRefresh, httpx.HandlerFunc(auth.Refresh))
	public.Post(api.PathLogout, httpx.HandlerFunc(auth.Logout))
	public.Post(api.PathPasskeyAuthBegin, httpx.Handle(keys.BeginLogin, httpx.NoBody()))
	public.Post(api.PathPasskeyAuthFinish, httpx.HandlerFunc(keys.FinishLogin))

	signedIn := public.Group("", session.Require())
	signedIn.Get(api.PathSession, httpx.Handle(sess.Get, httpx.NoBody()))
	signedIn.Get(api.PathSessions, httpx.Handle(sess.List, httpx.NoBody()))
	signedIn.Delete(api.PathSessionByID, httpx.HandlerFunc(sess.Revoke))
	signedIn.Post(api.PathRevokeOthers, httpx.Handle(sess.RevokeOthers, httpx.NoBody()))
	signedIn.Put(api.PathPassword, httpx.HandlerFunc(sess.ChangePassword))
	signedIn.Get(api.PathIdentities, httpx.Handle(idents.List, httpx.NoBody()))
	signedIn.Delete(api.PathIdentityByID, httpx.HandlerFunc(idents.Delete))
	signedIn.Get(api.PathPasskeys, httpx.Handle(keys.List, httpx.NoBody()))
	signedIn.Post(api.PathPasskeyRegBegin, httpx.Handle(keys.BeginRegistration, httpx.NoBody()))
	signedIn.Post(api.PathPasskeyRegFinish, httpx.Handle(keys.FinishRegistration))
	signedIn.Patch(api.PathPasskeyByID, httpx.Handle(keys.Rename))
	signedIn.Delete(api.PathPasskeyByID, httpx.HandlerFunc(keys.Delete))

	adm := signedIn.Group("", httpx.RequireRole(api.RoleAdmin))
	adm.Post(api.PathUsers, httpx.Handle(users.Create))
	adm.Put(api.PathUserAccess, httpx.Handle(users.SetAccess))
	adm.Get(api.PathUsers, httpx.Handle(users.List, httpx.NoBody()))
	adm.Get(api.PathUserByID, httpx.Handle(users.Get, httpx.NoBody()))
	adm.Put(api.PathUserDisabled, httpx.Handle(users.SetDisabled))
	adm.Get(api.PathUserSessions, httpx.Handle(users.Sessions, httpx.NoBody()))
	adm.Post(api.PathUserRevoke, httpx.Handle(users.RevokeSessions, httpx.NoBody()))
}
