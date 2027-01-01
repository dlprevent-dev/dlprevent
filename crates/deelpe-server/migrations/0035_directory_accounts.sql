-- An account whose password a directory checks (`Extension::password`), not
-- this server. Unlike an `external` one it keeps its second factor here: a
-- directory password has no MFA behind it. Without that check in the build
-- the account cannot sign in.
ALTER TABLE users ADD COLUMN directory BOOLEAN NOT NULL DEFAULT false;
