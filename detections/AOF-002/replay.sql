-- AOF-002 replay: Microsoft first-party client sign-in from a generic HTTP library.
-- Run from the root of the AIR-DS-2026-001 download:  duckdb < AOF-002.sql
WITH s AS (
  SELECT DISTINCT ON (json_extract_string(json, '$.Id'), json_extract_string(json, '$.TimeGenerated'))
         try_cast(json_extract_string(json, '$.TimeGenerated') AS TIMESTAMPTZ) AS ts,
         json_extract_string(json, '$.IPAddress')         AS ip,
         json_extract_string(json, '$.AppId')             AS app_id,
         json_extract_string(json, '$.AppDisplayName')    AS app,
         json_extract_string(json, '$.UserPrincipalName') AS upn,
         json_extract_string(json, '$.UserAgent')         AS user_agent,
         json_extract_string(json, '$.ResultType')        AS result
  FROM read_json_objects([
         'Azure Logs/law-mizan-soc/SigninLogs.jsonl.gz',
         'Azure Logs/law-mizan-soc/AADNonInteractiveUserSignInLogs.jsonl.gz',
         'Azure Logs/law-agenticir-mizan-tenant/SigninLogs.jsonl.gz',
         'Azure Logs/law-agenticir-mizan-tenant/AADNonInteractiveUserSignInLogs.jsonl.gz'], format = 'newline_delimited')
)
SELECT ip,
       time_bucket(INTERVAL 1 HOUR, ts) AS window_start,
       count(*) AS attempts,
       count(DISTINCT upn) AS users,
       count(DISTINCT app_id) AS apps,
       list(DISTINCT user_agent) AS user_agents,
       list(DISTINCT result) AS results,
       min(ts) AS first_seen
FROM s
WHERE app_id IN ('04b07795-8ddb-461a-bbee-02f9e1bf7b46',  -- Microsoft Azure CLI
                 '1950a258-227b-4e31-a9cf-717495945fc2',  -- Microsoft Azure PowerShell
                 '1b730954-1685-4b74-9bfd-dac224a7b894',  -- Azure Active Directory PowerShell
                 'd3590ed6-52b3-4102-aeff-aad2292ab01c',  -- Microsoft Office
                 '1fec8e78-bce4-4aaf-ab1b-5451cc387264',  -- Microsoft Teams
                 '14d82eec-204b-4c2f-b7e8-296a70dab67e')  -- Microsoft Graph Command Line Tools
  AND lower(regexp_extract(user_agent, '^([A-Za-z][A-Za-z0-9_.\-]*)', 1))
      IN ('curl', 'python-urllib', 'wget', 'go-http-client', 'okhttp', 'aiohttp', 'python-httpx')
GROUP BY ALL
ORDER BY window_start, ip;
