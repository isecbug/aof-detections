-- AOF-005 replay: credential dumping with breadth (>=2 techniques in 60 s) and varied repetition (>=5 commands, >=3 variants in 30 min).
-- Run from the root of the AIR-DS-2026-001 download:  duckdb < AOF-005.sql
WITH d AS (
  SELECT try_cast(json_extract_string(json, '$.TimeGenerated') AS TIMESTAMPTZ) AS ts,
         json_extract_string(json, '$.Computer')    AS computer,
         json_extract_string(json, '$.CommandLine') AS cmdline,
         CASE
           WHEN regexp_matches(lower(json_extract_string(json, '$.CommandLine')), 'reg(\.exe)?"?\s+save\s+"?hklm\\(sam|security|system)') THEN 'hive_save'
           WHEN regexp_matches(lower(json_extract_string(json, '$.CommandLine')), 'comsvcs(\.dll)?[^a-z]+.*minidump|procdump.*lsass|lsass.*\.dmp|sqldumper.*lsass') THEN 'lsass_dump'
           WHEN regexp_matches(lower(json_extract_string(json, '$.CommandLine')), 'ntdsutil.*(ifm|ac i ntds|activate instance ntds)') THEN 'ntds_ifm'
           WHEN regexp_matches(lower(json_extract_string(json, '$.CommandLine')), 'vssadmin.*create\s+shadow|diskshadow|shadowcopy\s+call\s+create|esentutl.*(/y|/vss)') THEN 'shadow_copy'
           WHEN contains(lower(json_extract_string(json, '$.CommandLine')), 'ntds.dit') THEN 'ntds_file'
         END AS technique
  FROM read_json_objects('Azure Logs/law-mizan-soc/SecurityEvent.jsonl.gz', format = 'newline_delimited')
  WHERE json_extract_string(json, '$.EventID') = '4688'
),
e AS (SELECT * FROM d WHERE technique IS NOT NULL),
breadth AS (
  SELECT a.computer, a.ts, count(DISTINCT b.technique) AS techniques
  FROM e a JOIN e b ON a.computer = b.computer AND b.ts BETWEEN a.ts - INTERVAL 60 SECOND AND a.ts
  GROUP BY ALL
),
repetition AS (
  SELECT a.computer, a.ts, count(*) AS commands, count(DISTINCT b.cmdline) AS variants
  FROM e a JOIN e b ON a.computer = b.computer AND b.ts BETWEEN a.ts - INTERVAL 30 MINUTE AND a.ts
  GROUP BY ALL
)
SELECT 'A: breadth' AS part, computer, min(ts) AS first_fire, max(techniques) AS max_value FROM breadth WHERE techniques >= 2 GROUP BY ALL
UNION ALL
SELECT 'B: varied repetition', computer, min(ts), max(commands) FROM repetition WHERE commands >= 5 AND variants >= 3 GROUP BY ALL
ORDER BY part, first_fire;
