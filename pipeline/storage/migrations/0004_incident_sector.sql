-- Secteur déclaré par la source de la revendication (non vérifié), distinct du code NAF Sirene.
ALTER TABLE incidents ADD COLUMN claimed_sector TEXT;
