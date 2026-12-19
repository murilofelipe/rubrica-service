-- 0002_atestado_por: o integrador (iss do JWT) que repassou IP e user-agent do signatário.
ALTER TABLE signers ADD COLUMN attested_by text;
