PRAGMA foreign_keys=ON;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA trusted_schema=OFF;
CREATE TABLE IF NOT EXISTS server (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1), service TEXT NOT NULL, paused INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS roots (
  fp TEXT PRIMARY KEY, cert BLOB NOT NULL, rev INTEGER NOT NULL DEFAULT 1,
  auto INTEGER NOT NULL, self_rotate INTEGER NOT NULL DEFAULT 0, policy INTEGER NOT NULL DEFAULT 1,
  lifetime INTEGER NOT NULL DEFAULT 7776000, renew_window INTEGER NOT NULL DEFAULT 1209600
);
CREATE TABLE IF NOT EXISTS root_metadata (
  root TEXT PRIMARY KEY REFERENCES roots, label TEXT NOT NULL DEFAULT '', deleted_at INTEGER
);
CREATE TABLE IF NOT EXISTS pending_key_removal (root TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS administrators (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL,
  created INTEGER NOT NULL, last_used INTEGER, revoked INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS distinct_admin_keys
  ON administrators(public_key) WHERE revoked IS NULL;
CREATE TABLE IF NOT EXISTS admin_nonces (
  administrator TEXT NOT NULL REFERENCES administrators, nonce TEXT NOT NULL, deadline INTEGER NOT NULL,
  PRIMARY KEY(administrator,nonce)
);
CREATE TABLE IF NOT EXISTS devices (
  root TEXT NOT NULL REFERENCES roots, id TEXT NOT NULL, pub BLOB NOT NULL, state TEXT NOT NULL,
  auth INTEGER NOT NULL DEFAULT 1, permissions TEXT NOT NULL DEFAULT '{}', PRIMARY KEY(root,id)
);
CREATE TABLE IF NOT EXISTS subjects (
  root TEXT NOT NULL REFERENCES roots, fp TEXT NOT NULL, owner TEXT,
  usage TEXT NOT NULL, custody TEXT NOT NULL, frozen TEXT, revoked INTEGER NOT NULL DEFAULT 0,
  CHECK(owner IS NOT NULL OR custody='managed'),
  PRIMARY KEY(root,fp), FOREIGN KEY(root,owner) REFERENCES devices(root,id)
);
CREATE TABLE IF NOT EXISTS invites (
  hash TEXT PRIMARY KEY,root TEXT NOT NULL REFERENCES roots, device TEXT, deadline INTEGER NOT NULL, permissions TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
  root TEXT NOT NULL,device TEXT NOT NULL,sub TEXT NOT NULL,
  PRIMARY KEY(root,device,sub),
  FOREIGN KEY(root,device) REFERENCES devices(root,id),
  FOREIGN KEY(root,sub) REFERENCES subjects(root,fp)
);
CREATE TABLE IF NOT EXISTS escrow (
  root TEXT NOT NULL,sub TEXT NOT NULL, version INTEGER NOT NULL, ciphertext BLOB NOT NULL,
  active INTEGER NOT NULL, PRIMARY KEY(root,sub,version),
  FOREIGN KEY(root,sub) REFERENCES subjects(root,fp)
);
CREATE UNIQUE INDEX IF NOT EXISTS active_blob ON escrow(root,sub) WHERE active=1;
CREATE TABLE IF NOT EXISTS pending_revocations(
  root TEXT NOT NULL REFERENCES roots,sub TEXT NOT NULL,reason TEXT NOT NULL,
  PRIMARY KEY(root,sub)
);
CREATE TABLE IF NOT EXISTS nonces (device TEXT NOT NULL,nonce TEXT NOT NULL,deadline INTEGER NOT NULL,PRIMARY KEY(device,nonce));
CREATE TABLE IF NOT EXISTS operations (
  root TEXT NOT NULL,device TEXT NOT NULL,id TEXT NOT NULL,sub TEXT NOT NULL,old TEXT,
  intent TEXT NOT NULL,auth INTEGER NOT NULL,policy INTEGER NOT NULL, status TEXT NOT NULL,
  challenge TEXT,expect TEXT,expect_old TEXT,expires INTEGER,revision INTEGER, deadline INTEGER NOT NULL,
  PRIMARY KEY(root,device,id), FOREIGN KEY(root,device) REFERENCES devices(root,id)
);
CREATE UNIQUE INDEX IF NOT EXISTS replacement ON operations(root,old)
  WHERE old IS NOT NULL AND status IN ('pending','approved','ready','confirm');
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY,created INTEGER NOT NULL,root TEXT NOT NULL,device TEXT,sub TEXT,action TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_administrators (
  seq INTEGER PRIMARY KEY REFERENCES audit ON DELETE CASCADE,
  administrator TEXT NOT NULL REFERENCES administrators
);
CREATE TABLE IF NOT EXISTS targets (
  root TEXT NOT NULL REFERENCES roots,name TEXT NOT NULL,settings TEXT NOT NULL,config INTEGER NOT NULL,
  desired INTEGER NOT NULL,verified INTEGER NOT NULL DEFAULT 0,verified_config INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,PRIMARY KEY(root,name)
);
CREATE TABLE IF NOT EXISTS wkd_paths (
  filesystem_path TEXT PRIMARY KEY, root TEXT NOT NULL,name TEXT NOT NULL,
  FOREIGN KEY(root,name) REFERENCES targets(root,name)
);
CREATE TABLE IF NOT EXISTS review_roots (root TEXT PRIMARY KEY REFERENCES roots);
CREATE TABLE IF NOT EXISTS review_escrow (
  root TEXT NOT NULL,sub TEXT NOT NULL,version INTEGER NOT NULL,
  PRIMARY KEY(root,sub), FOREIGN KEY(root,sub) REFERENCES subjects(root,fp)
);
DROP VIEW IF EXISTS pending_targets;
CREATE VIEW pending_targets AS
  SELECT * FROM targets t WHERE root NOT IN (SELECT root FROM review_roots)
    AND (
      (root NOT IN (SELECT root FROM root_metadata WHERE deleted_at IS NOT NULL)
       AND last_error IS NOT 'needs-review' AND last_error IS NOT 'withdraw-wkd'
       AND (verified_config<>config OR (verified<>desired AND json_array_length(settings,'$.uids')>0)))
      OR ((last_error='withdraw-wkd' OR root IN (SELECT root FROM root_metadata WHERE deleted_at IS NOT NULL))
          AND EXISTS(SELECT 1 FROM wkd_paths w WHERE w.root=t.root AND w.name=t.name))
    );
PRAGMA user_version=3;
