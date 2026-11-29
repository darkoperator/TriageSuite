-- title: Blackout gaps, and whether they line up
-- check: blackout_gap
-- needs: evtxtriage_events
-- columns: host, kind, channels, gap_start, gap_end, gap_seconds, inside_channels, open_from, open_to
-- Gaps of 24 hours or more in Security, System and Sysmon. A gap in one
-- channel is suspicious; the same gap in all of them is the machine switched
-- off. kind is aligned when the host has at least two of the three and every
-- one it has is silent across the whole gap (channels lists them), and
-- single_channel when one channel (channels) is silent while another of the
-- three (inside_channels) has events inside the gap. open_from and open_to
-- are the gap an hour wider at each end: the range a finding opens.
WITH e AS (
  SELECT _triage_host AS host, Channel AS channel, TimeCreated AS t
  FROM evtxtriage_events
  WHERE Channel IN ('Security', 'System', 'Microsoft-Windows-Sysmon/Operational')
    AND TimeCreated IS NOT NULL
),
present AS (
  SELECT host, count(DISTINCT channel) AS n,
         string_agg(DISTINCT channel, ', ' ORDER BY channel) AS channels
  FROM e GROUP BY host
),
merged AS (
  SELECT host, t, lag(t) OVER (PARTITION BY host ORDER BY t) AS prev FROM e
),
aligned AS (
  SELECT m.host, 'aligned' AS kind, p.channels, m.prev AS gap_start, m.t AS gap_end,
         CAST(NULL AS VARCHAR) AS inside_channels
  FROM merged m JOIN present p ON p.host = m.host
  WHERE m.prev IS NOT NULL
    AND date_diff('second', m.prev, m.t) >= 86400
    AND p.n >= 2
    AND (SELECT count(DISTINCT b.channel) FROM e b
          WHERE b.host = m.host AND b.t <= m.prev) = p.n
    AND (SELECT count(DISTINCT a.channel) FROM e a
          WHERE a.host = m.host AND a.t >= m.t) = p.n
),
own AS (
  SELECT host, channel, t, lag(t) OVER (PARTITION BY host, channel ORDER BY t) AS prev FROM e
),
single AS (
  SELECT o.host, 'single_channel' AS kind, o.channel AS channels,
         o.prev AS gap_start, o.t AS gap_end,
         (SELECT string_agg(DISTINCT i.channel, ', ' ORDER BY i.channel) FROM e i
           WHERE i.host = o.host AND i.channel <> o.channel
             AND i.t > o.prev AND i.t < o.t) AS inside_channels
  FROM own o
  WHERE o.prev IS NOT NULL AND date_diff('second', o.prev, o.t) >= 86400
)
SELECT host, kind, channels, gap_start, gap_end,
       date_diff('second', gap_start, gap_end) AS gap_seconds, inside_channels,
       gap_start - INTERVAL 1 HOUR AS open_from, gap_end + INTERVAL 1 HOUR AS open_to
FROM (SELECT * FROM aligned
      UNION ALL
      SELECT * FROM single WHERE inside_channels IS NOT NULL)
ORDER BY host, gap_start, kind, channels;
