ALTER TABLE dns_zones ADD COLUMN allocation_disabled boolean NOT NULL DEFAULT false;
ALTER TABLE dns_zones DROP CONSTRAINT dns_zones_scope_id_name_key;
CREATE UNIQUE INDEX dns_zones_active_name_713_uidx ON dns_zones(scope_id,name) WHERE NOT allocation_disabled;

CREATE FUNCTION site_cname_zone_retired_713(checked_scope uuid, checked_site uuid)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM cname_site_bindings binding
        JOIN cname_allocations allocation ON allocation.tenant_scope_id=binding.tenant_scope_id
            AND allocation.id=binding.current_allocation_id
        JOIN cname_hostname_claims claim ON claim.id=allocation.current_claim_id
        JOIN dns_zones zone ON zone.scope_id=claim.tenant_scope_id AND zone.id=claim.zone_id
        WHERE binding.tenant_scope_id=checked_scope AND binding.site_id=checked_site AND zone.allocation_disabled
    )
$$;
