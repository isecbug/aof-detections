-- SUP-001 replay: executables or scripts served from a web application's upload folder.
-- Run from the root of the AIR-DS-2026-001 download:  duckdb < SUP-001.sql
-- 10.10.4.0/24 is the lab's Application Gateway subnet: internet clients appear as these addresses in IIS.
WITH i AS (
  SELECT try_cast(json_extract_string(json, '$.TimeGenerated') AS TIMESTAMPTZ) AS ts,
         json_extract_string(json, '$.cIP')         AS client_ip,
         json_extract_string(json, '$.csUriStem')   AS uri,
         json_extract_string(json, '$.csUserAgent') AS user_agent
  FROM read_json_objects('Azure Logs/law-mizan-soc/W3CIISLog.jsonl.gz', format = 'newline_delimited')
  WHERE json_extract_string(json, '$.csMethod') = 'GET'
    AND regexp_matches(lower(json_extract_string(json, '$.csUriStem')), '/uploads?/.*\.(exe|dll|ps1|bat|cmd|msi|sys|bin|scr|hta|vbs|js)$')
)
SELECT client_ip,
       client_ip LIKE '10.10.4.%' AS via_gateway,
       count(*) AS downloads, list(DISTINCT uri) AS files, list(DISTINCT user_agent) AS user_agents,
       min(ts) AS first_seen, max(ts) AS last_seen
FROM i
GROUP BY ALL
ORDER BY first_seen;
