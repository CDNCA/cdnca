DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM dns_zones GROUP BY scope_id,name HAVING count(*)>1) THEN
        RAISE EXCEPTION 'migration 713 cannot roll back while historical DNS account authorities share a domain';
    END IF;
END $$;
DROP FUNCTION site_cname_zone_retired_713(uuid,uuid);
DROP INDEX dns_zones_active_name_713_uidx;
ALTER TABLE dns_zones ADD CONSTRAINT dns_zones_scope_id_name_key UNIQUE(scope_id,name);
ALTER TABLE dns_zones DROP COLUMN allocation_disabled;
