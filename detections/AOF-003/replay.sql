-- AOF-003 replay: persistent sign-in attempts against a locked account (AADSTS50053).
-- Run from the root of the AIR-DS-2026-001 download:  duckdb < AOF-003.sql
WITH s AS (
  SELECT DISTINCT ON (json_extract_string(json, '$.Id'), json_extract_string(json, '$.TimeGenerated'))
         try_cast(json_extract_string(json, '$.TimeGenerated') AS TIMESTAMPTZ) AS ts,
         json_extract_string(json, '$.IPAddress')         AS ip,
         json_extract_string(json, '$.UserPrincipalName') AS upn,
         json_extract_string(json, '$.UserAgent')         AS user_agent
  FROM read_json_objects([
         'Azure Logs/law-mizan-soc/SigninLogs.jsonl.gz',
         'Azure Logs/law-mizan-soc/AADNonInteractiveUserSignInLogs.jsonl.gz',
         'Azure Logs/law-agenticir-mizan-tenant/SigninLogs.jsonl.gz',
         'Azure Logs/law-agenticir-mizan-tenant/AADNonInteractiveUserSignInLogs.jsonl.gz'], format = 'newline_delimited')
  WHERE json_extract_string(json, '$.ResultType') = '50053'
),
r AS (
  SELECT *, row_number() OVER (PARTITION BY ip, upn ORDER BY ts) AS n,
         min(ts) OVER (PARTITION BY ip, upn) AS first_lockout,
         max(ts) OVER (PARTITION BY ip, upn) AS last_lockout,
         count(*) OVER (PARTITION BY ip, upn) AS total
  FROM s
)
SELECT ip, upn, first_lockout, ts AS twentieth_lockout, last_lockout, total,
       datediff('minute', first_lockout, last_lockout) AS span_minutes, user_agent
FROM r
WHERE n = 20 AND datediff('minute', first_lockout, last_lockout) >= 30;
