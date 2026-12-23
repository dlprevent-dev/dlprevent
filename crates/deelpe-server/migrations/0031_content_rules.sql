-- Content rules: what data looks like, wherever it lies. The body is
-- `deelpe_core::content::ContentRule`, the id repeated in it.
CREATE TABLE content_rules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    body jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
