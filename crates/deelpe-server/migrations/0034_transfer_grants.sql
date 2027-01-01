-- Temporary permissions: until `until`, one device may send what lies under
-- `path` in the folder of a strict rule to `destinations` as well. They go
-- out with the rule, and the agent checks the end itself.
CREATE TABLE transfer_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id uuid NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    -- The folder the rule had then. A rule pointed at another folder must not
    -- take its permissions along.
    rule_path text NOT NULL,
    agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    -- Relative to the folder; empty: all of it.
    path text NOT NULL,
    destinations text[] NOT NULL,
    reason text NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    until timestamptz NOT NULL
);
CREATE INDEX transfer_grants_agent ON transfer_grants (agent_id);
