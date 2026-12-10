-- AOF-004 variant A replay: AD replication (DCSync) refused for two or more accounts within 10 minutes.
-- Run from the root of the AIR-DS-2026-001 download:  duckdb < AOF-004A.sql
WITH f AS (
  SELECT try_cast(json_extract_string(json, '$.TimeGenerated') AS TIMESTAMPTZ) AS ts,
         json_extract_string(json, '$.Computer')        AS computer,
         json_extract_string(json, '$.SubjectUserName') AS account
  FROM read_json_objects('Azure Logs/law-mizan-soc/SecurityEvent.jsonl.gz', format = 'newline_delimited')
  WHERE json_extract_string(json, '$.EventID') = '4662'
    AND json_extract_string(json, '$.Keywords') = '0x8010000000000000'          -- audit failure
    AND (json_extract_string(json, '$.Properties') ILIKE '%1131f6aa-9c07-11d1-f79f-00c04fc2dcd2%'   -- Get-Changes
      OR json_extract_string(json, '$.Properties') ILIKE '%1131f6ad-9c07-11d1-f79f-00c04fc2dcd2%')  -- Get-Changes-All
)
SELECT computer,
       time_bucket(INTERVAL 10 MINUTE, ts) AS window_start,
       count(DISTINCT account) AS accounts,
       list(DISTINCT account) AS account_list,
       count(*) AS attempts, min(ts) AS first_seen, max(ts) AS last_seen
FROM f
GROUP BY ALL
HAVING accounts >= 2;
