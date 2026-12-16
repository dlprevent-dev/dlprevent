-- Preserve the behaviour of deployed strict, enforced Windows rules.
ALTER TABLE rules ADD COLUMN windows_copy jsonb NOT NULL DEFAULT '"report"'
    CHECK (windows_copy IN ('"report"', '"quarantine"', '"delete"'));
UPDATE rules SET windows_copy = '"delete"' WHERE strict AND enforce;
