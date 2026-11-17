CREATE TABLE auth_identities (
  id           bigserial   PRIMARY KEY,
  user_id      bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  provider     text        NOT NULL,
  subject      text        NOT NULL,
  email        text        NOT NULL DEFAULT '',
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  UNIQUE (provider, subject)
);

CREATE INDEX auth_identities_user_id ON auth_identities (user_id);

CREATE TABLE auth_passkeys (
  id            bigserial   PRIMARY KEY,
  user_id       bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  credential_id text        NOT NULL UNIQUE,
  public_key    text        NOT NULL,
  sign_count    bigint      NOT NULL DEFAULT 0,
  transports    text        NOT NULL DEFAULT '',
  aaguid        text        NOT NULL DEFAULT '',
  name          text        NOT NULL DEFAULT '',
  credential    text        NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_used_at  timestamptz
);

CREATE INDEX auth_passkeys_user_id ON auth_passkeys (user_id);

CREATE TABLE auth_webauthn_handles (
  user_id bigint PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
  handle  text   NOT NULL UNIQUE
);
