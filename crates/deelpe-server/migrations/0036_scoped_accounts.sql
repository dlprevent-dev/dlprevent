-- An account that sees only part of the fleet. Which part, only a build with
-- `Extension::access` knows; one without refuses the account instead of
-- showing it everything.
ALTER TABLE users ADD COLUMN scoped BOOLEAN NOT NULL DEFAULT false;
