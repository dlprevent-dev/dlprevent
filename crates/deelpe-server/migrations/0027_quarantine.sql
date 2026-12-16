-- One immutable local record per agent and entry. A command is pending
-- until this same agent acknowledges its unique revision.
CREATE TABLE quarantine (
    agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    entry_id text COLLATE "C" NOT NULL,
    metadata jsonb NOT NULL,
    present boolean NOT NULL DEFAULT true,
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    pending text CHECK (pending IN ('restore', 'delete')),
    requested_at timestamptz,
    requested_by text,
    result text CHECK (result IN ('restored', 'deleted', 'failed')),
    message text,
    completed_at timestamptz,
    PRIMARY KEY (agent_id, entry_id)
);
CREATE INDEX quarantine_pending ON quarantine (agent_id, requested_at) WHERE pending IS NOT NULL;
