-- Profiles of the LLM guard (dlprevent-guard), made in the dashboard.
CREATE TABLE guard_profiles (
    name text COLLATE "C" PRIMARY KEY,
    body jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
-- Which profile each route of this machine's guard gets. NULL: nobody has
-- said so here, the guard's own .env holds.
ALTER TABLE agents ADD COLUMN guard_routes jsonb;
