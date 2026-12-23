-- Clients the open guard lets through: [{"protocol": "sftp", "from": ["10.0.5.0/24"]}].
ALTER TABLE rules ADD COLUMN linux_guard_exceptions JSONB NOT NULL DEFAULT '[]';
