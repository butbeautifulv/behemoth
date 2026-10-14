-- Engagement focus vector (hard depth-first across vectors).
-- Backfill of focus_vector_id + shelving non-focus actives runs in migrate.rs
-- (Turso rejects correlated subqueries in UPDATE SET/WHERE).
ALTER TABLE engagement ADD COLUMN focus_vector_id INTEGER REFERENCES attack_vector(id);
