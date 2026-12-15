-- NULL disables guarding. An empty array denies every program.
ALTER TABLE rules ADD COLUMN linux_guard TEXT[];
