//! The read model: `v_*` views per kind and the compatibility views with the old table names, each
//! with `facts` as its only source. `_src` and other metadata keys are never projected, except
//! `_legacy`, which the compat views read so a migrated row comes back exactly as written.

/// The common tail of every per-kind view.
macro_rules! tail {
    () => {
        "f.scope, f.scope_reason, f.evidence, f.source_lane, f.run_id, f.first_seen, f.last_seen"
    };
}

/// `proto` of a compat row: the legacy value for a migrated fact, else `tcp` when the fact has a port.
macro_rules! compat_proto {
    () => {
        "CASE WHEN json_type(f.attrs,'$._legacy') IS NOT NULL THEN json_extract(f.attrs,'$._legacy.proto') \
         WHEN f.port IS NULL THEN NULL ELSE 'tcp' END"
    };
}

/// `service` of a compat row: the legacy value for a migrated fact, else the canon of the service
/// fact on the same ip and port.
macro_rules! compat_service {
    () => {
        "CASE WHEN json_type(f.attrs,'$._legacy') IS NOT NULL THEN json_extract(f.attrs,'$._legacy.service') \
         ELSE (SELECT json_extract(s.attrs,'$.canon') FROM facts s WHERE s.engagement_id=f.engagement_id AND s.kind='service' \
         AND s.identity = json_extract(f.attrs,'$.ip') || '|' || f.port || '|tcp') END"
    };
}

/// Join a fact to its legacy target row (compat views need `target_id`).
macro_rules! target_join {
    () => {
        "FROM facts f JOIN targets t ON t.engagement_id=f.engagement_id AND t.host=json_extract(f.attrs,'$.ip')"
    };
}

/// `(view name, CREATE VIEW statement)`, in creation order.
pub static VIEWS: &[(&str, &str)] = &[
    (
        "v_hosts",
        concat!(
            "CREATE VIEW v_hosts AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, ",
            "json_extract(f.attrs,'$.provider') AS provider, json_extract(f.attrs,'$.cdn') AS cdn, f.depth, ",
            "t.id AS target_id, t.authorized_at, ",
            tail!(),
            " FROM facts f LEFT JOIN targets t ON t.engagement_id=f.engagement_id AND t.host=f.identity WHERE f.kind='host'"
        ),
    ),
    (
        "v_services",
        concat!(
            "CREATE VIEW v_services AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, ",
            "CAST(json_extract(f.attrs,'$.port') AS INTEGER) AS port, json_extract(f.attrs,'$.proto') AS proto, ",
            "json_extract(f.attrs,'$.canon') AS canon, json_extract(f.attrs,'$.name') AS name, ",
            "json_extract(f.attrs,'$.product') AS product, json_extract(f.attrs,'$.version') AS version, ",
            "json_extract(f.attrs,'$.extra') AS extra, json_extract(f.attrs,'$.tunnel') AS tunnel, ",
            "json_extract(f.attrs,'$.cpe') AS cpe_json, json_extract(f.attrs,'$.scripts') AS scripts_json, ",
            "json_extract(f.attrs,'$.fingerprint') AS fingerprint, ",
            "(SELECT json_extract(p.attrs,'$.state') FROM facts p WHERE p.engagement_id=f.engagement_id AND p.kind='port' AND p.identity=f.identity) AS state, ",
            tail!(),
            " FROM facts f WHERE f.kind='service'"
        ),
    ),
    (
        "v_web_roots",
        concat!(
            "CREATE VIEW v_web_roots AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.base_url') AS base_url, ",
            "json_extract(f.attrs,'$.ip') AS host, json_extract(f.attrs,'$.port') AS port, json_extract(f.attrs,'$.hostname') AS hostname, ",
            "json_extract(f.attrs,'$.status') AS status, json_extract(f.attrs,'$.title') AS title, ",
            "json_extract(f.attrs,'$.redirect_target') AS redirect_target, json_extract(f.attrs,'$.reach') AS reach, ",
            tail!(),
            " FROM facts f WHERE f.kind='web_root'"
        ),
    ),
    (
        "v_findings",
        concat!(
            "CREATE VIEW v_findings AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, ",
            "json_extract(f.attrs,'$.port') AS port, json_extract(f.attrs,'$.web_root') AS web_root, ",
            "json_extract(f.attrs,'$.source') AS source, json_extract(f.attrs,'$.reference') AS reference, ",
            "json_extract(f.attrs,'$.title') AS title, json_extract(f.attrs,'$.cves') AS cves_json, ",
            "json_extract(f.attrs,'$.severity') AS severity, json_extract(f.attrs,'$.kev') AS kev, json_extract(f.attrs,'$.poc') AS poc, ",
            "json_extract(f.attrs,'$.template') AS template, json_extract(f.attrs,'$.epss') AS epss, ",
            tail!(),
            " FROM facts f WHERE f.kind='vuln'"
        ),
    ),
    (
        "v_credentials",
        concat!(
            "CREATE VIEW v_credentials AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, f.port, ",
            "json_extract(f.attrs,'$.service') AS service, json_extract(f.attrs,'$.principal') AS principal, ",
            "json_extract(f.attrs,'$.secret') AS secret, json_extract(f.attrs,'$.kind') AS kind, ",
            tail!(),
            " FROM facts f WHERE f.kind='cred'"
        ),
    ),
    (
        "v_access",
        concat!(
            "CREATE VIEW v_access AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, ",
            "json_extract(f.attrs,'$.port') AS port, json_extract(f.attrs,'$.principal') AS principal, json_extract(f.attrs,'$.level') AS level, ",
            tail!(),
            " FROM facts f WHERE f.kind='access'"
        ),
    ),
    (
        "v_users",
        concat!(
            "CREATE VIEW v_users AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.principal') AS principal, ",
            "json_extract(f.attrs,'$.domain') AS domain, json_extract(f.attrs,'$.display_name') AS display_name, ",
            "json_extract(f.attrs,'$.sources') AS sources_json, ",
            tail!(),
            " FROM facts f WHERE f.kind='user'"
        ),
    ),
    (
        "v_domains",
        concat!(
            "CREATE VIEW v_domains AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.name') AS name, ",
            "json_extract(f.attrs,'$.kind') AS kind, di.id AS domain_info_id, json_extract(di.attrs,'$.netbios') AS netbios, ",
            "json_extract(di.attrs,'$.sid') AS sid, json_extract(di.attrs,'$.functional_level') AS functional_level, ",
            "json_extract(di.attrs,'$.forest') AS forest, json_extract(di.attrs,'$.base_dn') AS base_dn, ",
            tail!(),
            " FROM facts f LEFT JOIN facts di ON di.engagement_id=f.engagement_id AND di.kind='domain_info' AND di.identity=f.identity ",
            "WHERE f.kind='domain'"
        ),
    ),
    (
        "v_dcs",
        concat!(
            "CREATE VIEW v_dcs AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, ",
            "json_extract(f.attrs,'$.domain') AS domain, json_extract(f.attrs,'$.roles') AS roles_json, ",
            "json_extract(f.attrs,'$.srv_evidence') AS srv_evidence_json, ",
            tail!(),
            " FROM facts f WHERE f.kind='dc'"
        ),
    ),
    (
        "v_password_policy",
        concat!(
            "CREATE VIEW v_password_policy AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, ",
            "json_extract(f.attrs,'$.lockout_threshold') AS lockout_threshold, json_extract(f.attrs,'$.lockout_window_min') AS lockout_window_min, ",
            "json_extract(f.attrs,'$.min_length') AS min_length, json_extract(f.attrs,'$.complexity') AS complexity, ",
            tail!(),
            " FROM facts f WHERE f.kind='password_policy'"
        ),
    ),
    (
        "v_auth_surfaces",
        concat!(
            "CREATE VIEW v_auth_surfaces AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, ",
            "json_extract(f.attrs,'$.port') AS port, json_extract(f.attrs,'$.kind') AS kind, json_extract(f.attrs,'$.detail') AS detail, ",
            tail!(),
            " FROM facts f WHERE f.kind='auth_surface'"
        ),
    ),
    (
        "v_misconfigs",
        concat!(
            "CREATE VIEW v_misconfigs AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, ",
            "json_extract(f.attrs,'$.port') AS port, json_extract(f.attrs,'$.kind') AS kind, json_extract(f.attrs,'$.detail') AS detail, ",
            tail!(),
            " FROM facts f WHERE f.kind='misconfig'"
        ),
    ),
    (
        "v_relay_targets",
        "CREATE VIEW v_relay_targets AS SELECT DISTINCT engagement_id, json_extract(attrs,'$.ip') AS host \
         FROM facts WHERE kind='misconfig' AND json_extract(attrs,'$.kind')='smb_signing_not_required' AND scope='in_scope'",
    ),
    (
        "v_shares",
        concat!(
            "CREATE VIEW v_shares AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.ip') AS host, ",
            "json_extract(f.attrs,'$.proto') AS proto, json_extract(f.attrs,'$.name') AS name, ",
            "json_extract(f.attrs,'$.share_type') AS share_type, json_extract(f.attrs,'$.comment') AS comment, ",
            "json_extract(f.attrs,'$.access') AS access, json_extract(f.attrs,'$.via') AS via, ",
            "json_extract(f.attrs,'$.entries_sample') AS entries_sample_json, json_extract(f.attrs,'$.entry_count') AS entry_count, ",
            tail!(),
            " FROM facts f WHERE f.kind='share'"
        ),
    ),
    (
        "v_loot",
        concat!(
            "CREATE VIEW v_loot AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.path') AS path, ",
            "json_extract(f.attrs,'$.kind') AS kind, json_extract(f.attrs,'$.origin') AS origin, json_extract(f.attrs,'$.size') AS size, ",
            tail!(),
            " FROM facts f WHERE f.kind='loot'"
        ),
    ),
    (
        "v_generated_files",
        concat!(
            "CREATE VIEW v_generated_files AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.kind') AS kind, ",
            "json_extract(f.attrs,'$.path') AS path, ",
            tail!(),
            " FROM facts f WHERE f.kind='generated_file'"
        ),
    ),
    (
        "v_approvals_pending",
        "CREATE VIEW v_approvals_pending AS SELECT id, engagement_id, kind, fact_id, lane_run_id, batch_key, summary, evidence, \
         argv_json, created FROM approvals WHERE state='pending'",
    ),
    (
        "v_handoffs",
        concat!(
            "CREATE VIEW v_handoffs AS SELECT f.engagement_id, f.id AS fact_id, json_extract(f.attrs,'$.subject') AS subject, ",
            "json_extract(f.attrs,'$.reason') AS reason, json_extract(f.attrs,'$.fact_id') AS source_fact_id, ",
            tail!(),
            " FROM facts f WHERE f.kind='handoff'"
        ),
    ),
    // --- compatibility views for today's wbird: old names, old columns, facts as the only source ---
    (
        "services",
        concat!(
            "CREATE VIEW services AS SELECT t.id AS target_id, CAST(json_extract(f.attrs,'$.port') AS INTEGER) AS port, ",
            "json_extract(f.attrs,'$.proto') AS proto, ",
            "COALESCE((SELECT CASE json_extract(p.attrs,'$.state') WHEN 'closed' THEN 'gone' WHEN 'open_filtered' THEN 'open|filtered' ",
            "ELSE json_extract(p.attrs,'$.state') END FROM facts p WHERE p.engagement_id=f.engagement_id AND p.kind='port' AND p.identity=f.identity), 'open') AS state, ",
            "json_extract(f.attrs,'$.name') AS name, json_extract(f.attrs,'$.canon') AS canon, ",
            "json_extract(f.attrs,'$.product') AS product, json_extract(f.attrs,'$.version') AS version, ",
            "json_extract(f.attrs,'$.extra') AS extra, json_extract(f.attrs,'$.tunnel') AS tunnel, ",
            "json_extract(f.attrs,'$.fingerprint') AS fingerprint, ",
            "COALESCE((SELECT group_concat('[' || s.key || ']' || char(10) || s.value, char(10)) FROM json_each(f.attrs,'$.scripts') s), '') AS scripts, ",
            "f.last_seen ",
            target_join!(),
            " WHERE f.kind='service'"
        ),
    ),
    (
        "credentials",
        concat!(
            "CREATE VIEW credentials AS SELECT t.id AS target_id, json_extract(f.attrs,'$.principal') AS principal, ",
            "json_extract(f.attrs,'$.secret') AS secret, ",
            "CASE WHEN json_type(f.attrs,'$._legacy.kind')='text' THEN json_extract(f.attrs,'$._legacy.kind') ELSE json_extract(f.attrs,'$.kind') END AS kind, ",
            "f.source_lane AS source_rule, f.run_id, f.port, ",
            compat_proto!(),
            " AS proto, json_extract(f.attrs,'$.service') AS service, f.evidence, f.last_seen ",
            target_join!(),
            " WHERE f.kind='cred'"
        ),
    ),
    (
        "access_levels",
        concat!(
            "CREATE VIEW access_levels AS SELECT t.id AS target_id, json_extract(f.attrs,'$.principal') AS principal, ",
            "json_extract(f.attrs,'$.level') AS level, f.source_lane AS source_rule, f.run_id, f.port, ",
            compat_proto!(),
            " AS proto, ",
            compat_service!(),
            " AS service, f.evidence, f.last_seen ",
            target_join!(),
            " WHERE f.kind='access'"
        ),
    ),
    (
        "findings",
        concat!(
            "CREATE VIEW findings AS SELECT t.id AS target_id, json_extract(f.attrs,'$.source') AS source, ",
            "json_extract(f.attrs,'$.reference') AS ref, json_extract(f.attrs,'$.title') AS name, ",
            "CASE WHEN json_type(f.attrs,'$._legacy') IS NOT NULL THEN json_extract(f.attrs,'$._legacy.cve') ",
            "ELSE (SELECT c.value FROM json_each(f.attrs,'$.cves') c LIMIT 1) END AS cve, ",
            "CASE WHEN json_type(f.attrs,'$._legacy.severity')='text' THEN json_extract(f.attrs,'$._legacy.severity') ELSE json_extract(f.attrs,'$.severity') END AS severity, ",
            "f.port, ",
            compat_proto!(),
            " AS proto, ",
            compat_service!(),
            " AS service, f.source_lane AS source_rule, f.evidence, f.last_seen ",
            target_join!(),
            " WHERE f.kind='vuln'"
        ),
    ),
];

/// The compat view names: the legacy table names they stand in for.
pub const COMPAT: &[&str] = &["services", "credentials", "access_levels", "findings"];

/// Drop and recreate every view (definitions may change between versions; views hold no data).
pub fn create_all(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    for (name, sql) in VIEWS {
        conn.execute_batch(&format!("DROP VIEW IF EXISTS {name}; {sql};"))?;
    }
    Ok(())
}

/// A hash of every view definition, so `create_all` only runs when they changed.
pub fn definitions_hash() -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (name, sql) in VIEWS {
        h.update(name.as_bytes());
        h.update([0u8]);
        h.update(sql.as_bytes());
        h.update([0u8]);
    }
    hex::encode(h.finalize())
}
