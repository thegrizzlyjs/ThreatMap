-- Niveau de précision conservé avec les coordonnées pour empêcher une précision inventée.
ALTER TABLE organizations ADD COLUMN location_precision TEXT
    CHECK (location_precision IS NULL OR location_precision IN ('L1', 'L2', 'L3', 'L4'));