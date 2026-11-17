package principal

import (
	"context"
	"testing"
	"time"

	"github.com/ahmedbaig/dashboard-auth/authkit/tokens"
	"github.com/ahmedbaig/go-backend-http"
	"github.com/ahmedbaig/go-backend-types"
	"google.golang.org/grpc/metadata"
)

func incoming(pairs ...string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs(pairs...))
}

func TestAuthenticate(t *testing.T) {
	priv, pub := tokens.Generate()
	v := tokens.NewVerifier("dashboard-edge", pub)
	good, _ := tokens.NewSigner(priv, "dashboard-edge").Internal(types.User{ID: 9, Email: "a@b.c"}, "sid-9", time.Minute)

	ctx, err := Authenticate(incoming(MDUserToken, good), v)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Require(ctx)
	if err != nil || p.SID != "sid-9" || p.User.ID != 9 {
		t.Fatalf("%+v %v", p, err)
	}

	ctx, err = Authenticate(incoming("x-user", `{"id":1,"roles":["admin"]}`), v)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Require(ctx); httpx.AsError(err).Code != httpx.CodeUnauthenticated {
		t.Fatal("plain x-user header must not count as a signed user")
	}

	if _, err := Authenticate(incoming(MDUserToken, "garbage"), v); httpx.AsError(err).Code != httpx.CodeUnauthenticated {
		t.Fatalf("garbage token: %v", err)
	}

	expired, _ := tokens.NewSigner(priv, "dashboard-edge").Internal(types.User{ID: 9}, "sid-9", -time.Minute)
	if _, err := Authenticate(incoming(MDUserToken, expired), v); httpx.AsError(err).Code != httpx.CodeSessionExpired {
		t.Fatalf("expired token: %v", err)
	}
	wrongIssuer, _ := tokens.NewSigner(priv, "dashboard-auth").Internal(types.User{ID: 9}, "sid-9", time.Minute)
	if _, err := Authenticate(incoming(MDUserToken, wrongIssuer), v); httpx.AsError(err).Code != httpx.CodeUnauthenticated {
		t.Fatalf("wrong issuer: %v", err)
	}

	admin := With(context.Background(), Principal{User: types.User{ID: 1, Roles: []string{"admin"}}, SID: "s"})
	if _, err := RequireRole(admin, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := RequireRole(With(context.Background(), Principal{User: types.User{ID: 2}, SID: "s"}), "admin"); httpx.AsError(err).Code != httpx.CodeForbidden {
		t.Fatalf("non-admin: %v", err)
	}
}
