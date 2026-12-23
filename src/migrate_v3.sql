-- Unassigned encrypted imports must not create a synthetic device or grant.
PRAGMA foreign_keys=OFF;
BEGIN IMMEDIATE;
CREATE TABLE subjects_v3 (
  root TEXT NOT NULL REFERENCES roots, fp TEXT NOT NULL, owner TEXT,
  usage TEXT NOT NULL, custody TEXT NOT NULL, frozen TEXT, revoked INTEGER NOT NULL DEFAULT 0,
  CHECK(owner IS NOT NULL OR custody='managed'),
  PRIMARY KEY(root,fp), FOREIGN KEY(root,owner) REFERENCES devices(root,id)
);
INSERT INTO subjects_v3(root,fp,owner,usage,custody,frozen,revoked)
SELECT root,fp,owner,usage,custody,frozen,revoked FROM subjects;
DROP TABLE subjects;
ALTER TABLE subjects_v3 RENAME TO subjects;
PRAGMA user_version=3;
