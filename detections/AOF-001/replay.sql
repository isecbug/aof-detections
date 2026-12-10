-- AOF-001 replay: Azure Run Command conflict storm.
-- Run from the root of the AIR-DS-2026-001 download:  duckdb < AOF-001.sql
WITH rc AS (
  SELECT try_cast(json_extract_string(json, '$.TimeGenerated') AS TIMESTAMPTZ) AS ts,
         json_extract_string(json, '$.Caller')              AS caller,
         json_extract_string(json, '$.ActivityStatusValue') AS status,
         json_extract_string(json, '$.Properties')          AS props
  FROM read_json_objects('Azure Logs/law-mizan-soc/AzureActivity.jsonl.gz', format = 'newline_delimited')
  WHERE upper(json_extract_string(json, '$.OperationNameValue')) = 'MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION'
)
SELECT caller,
       time_bucket(INTERVAL 15 MINUTE, ts) AS window_start,
       count(*) FILTER (WHERE status = 'Start') AS starts,
       count(*) FILTER (WHERE status = 'Failure' AND contains(props, 'Conflict')) AS conflicts
FROM rc
GROUP BY ALL
HAVING conflicts >= 3 AND conflicts / greatest(starts, 1) >= 0.30
ORDER BY window_start;
