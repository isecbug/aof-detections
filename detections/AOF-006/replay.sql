-- AOF-006 replay: one identity reads across >=3 namespaces in 10 s with >=2 refusals.
-- Run from the root of the AIR-DS-2026-001 download:  duckdb < AOF-006.sql
WITH k AS (
  SELECT try_cast(json_extract_string(json, '$._source."@timestamp"') AS TIMESTAMPTZ) AS ts,
         json_extract_string(json, '$._source.k8s.audit.sourceIPs[0]')          AS src,
         json_extract_string(json, '$._source.k8s.audit.user.username')         AS identity,
         json_extract_string(json, '$._source.k8s.audit.objectRef.namespace')   AS namespace,
         json_extract_string(json, '$._source.k8s.audit.responseStatus.code')   AS code
  FROM read_json_objects('ELK Logs/ELASTIC-LIVE-20261207/events/logs-k8s.audit-mizan.ndjson.gz', format = 'newline_delimited')
  WHERE json_extract_string(json, '$._source.k8s.audit.verb') IN ('get', 'list', 'watch')
)
SELECT src, identity,
       time_bucket(INTERVAL 10 SECOND, ts) AS window_start,
       count(DISTINCT namespace) AS namespaces,
       count(*) FILTER (WHERE code = '403') AS denied,
       count(*) AS requests
FROM k
GROUP BY ALL
HAVING namespaces >= 3 AND denied >= 2
ORDER BY window_start;
