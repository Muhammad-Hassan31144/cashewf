ALTER TABLE directory_revisions ADD COLUMN domain_id TEXT;
ALTER TABLE directory_revisions ADD COLUMN source TEXT;
CREATE TABLE evidence_records (
 dir_id TEXT NOT NULL REFERENCES directory_revisions(id),
 id TEXT NOT NULL, source TEXT NOT NULL, excerpt TEXT NOT NULL,
 observed_at TEXT, coverage TEXT NOT NULL CHECK(coverage IN ('complete','partial','unknown')),
 PRIMARY KEY(dir_id,id));
CREATE TABLE ad_objects (
 dir_id TEXT NOT NULL REFERENCES directory_revisions(id),
 object_id TEXT NOT NULL, fixture_id TEXT NOT NULL, name TEXT NOT NULL,
 type TEXT NOT NULL CHECK(type IN ('user','group','computer','ou')),
 sid TEXT, dn TEXT, evidence_id TEXT NOT NULL,
 PRIMARY KEY(dir_id,object_id), UNIQUE(dir_id,fixture_id),
 FOREIGN KEY(dir_id,evidence_id) REFERENCES evidence_records(dir_id,id));
