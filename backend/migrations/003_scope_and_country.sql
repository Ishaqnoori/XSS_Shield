-- Schema version 3: separate MONITORING SCOPE from GEOGRAPHIC METADATA.
--   scope         which site list the site was selected from: IN, GLOBAL or MANUAL (added by hand)
--   tld           the domain ending (.in, .com, ...): a fact about the name, NOT a location
--   country_code  ISO country code ONLY when known from a reliable source (set by the administrator);
--                 otherwise UNKNOWN. A .com site is not necessarily American, a .in site not hosted in India.
-- The older "region" column is no longer used.
ALTER TABLE sites ADD COLUMN scope TEXT NOT NULL DEFAULT 'MANUAL';
ALTER TABLE sites ADD COLUMN tld TEXT;
ALTER TABLE sites ADD COLUMN country_code TEXT NOT NULL DEFAULT 'UNKNOWN';
