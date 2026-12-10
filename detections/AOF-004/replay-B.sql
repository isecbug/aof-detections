-- AOF-004 variant B replay: Kubernetes secrets requested with two or more identities from one source, at least one denied.
-- Run from the root of the AIR-DS-2026-001 download:  duckdb < AOF-004B.sql
WITH k AS (
  SELECT try_cast(json_extract_string(json, '$._source."@timestamp"') AS TIMESTAMPTZ) AS ts,
         json_extract_string(json, '$._source.k8s.audit.sourceIPs[0]')           AS src,
         json_extract_string(json, '$._source.k8s.audit.user.username')          AS identity,
         json_extract_string(json, '$._source.k8s.audit.responseStatus.code')    AS code
  FROM read_json_objects('ELK Logs/ELASTIC-LIVE-20261207/events/logs-k8s.audit-mizan.ndjson.gz', format = 'newline_delimited')
  WHERE json_extract_string(json, '$._source.k8s.audit.objectRef.resource') = 'secrets'
)
SELECT src,
       time_bucket(INTERVAL 5 MINUTE, ts) AS window_start,
       count(DISTINCT identity) AS identities,
       list(DISTINCT identity) AS identity_list,
       count(*) FILTER (WHERE code = '403') AS denied,
       count(*) AS requests
FROM k
GROUP BY ALL
HAVING identities >= 2 AND denied >= 1
ORDER BY window_start;
