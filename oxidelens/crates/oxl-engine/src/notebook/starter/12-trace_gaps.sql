-- title: What a trace could not see
-- check: trace_gaps
-- needs: trace_gaps
-- columns: trace, host, severity, gaps, kinds, first_kinds
-- One row per trace and host, the amber ones first: how many gaps the trace
-- lists, of how many kinds, and the first five kinds in words, those that make
-- the row amber first, and then in the trace's order, the most important
-- first. A host that is empty is a gap that names none. It is info when every
-- kind is one that tells how to read the trace, and amber when evidence can be
-- missing or damaged, or a kind is not known here, which shows its own name. A
-- trace is a reading of the logs: what it says of a gap in them replaces none
-- of the other checks. No row can also mean that no trace is loaded: Needs
-- attention tells the two apart.
WITH known(kind, is_info, label) AS (
  VALUES
    ('lead_not_collected', false, 'the traced host was not collected'),
    ('input_unread', false, 'part of the input could not be read'),
    ('cleared', false, 'a log was cleared'),
    ('log_missing', false, 'a log was not collected'),
    ('log_empty', false, 'a log has no records'),
    ('log_unread', false, 'a log could not be read in full'),
    ('log_left', false, 'a log was not read to its end'),
    ('other_logs_damaged', false, 'damaged logs of an unknown channel'),
    ('hive_unread', false, 'the SYSTEM hive could not be read'),
    ('prefetch_unread', false, 'Prefetch files could not be read'),
    ('records_skipped', false, 'damaged records were skipped'),
    ('starts_late', false, 'a log begins late'),
    ('ends_early', false, 'the records end early'),
    ('no_events_found', false, 'none of some kinds of events found'),
    ('forwarded_events', false, 'forwarded events were not read'),
    ('user_only', true, 'only one account is reported'),
    ('prefetch_only', true, 'program runs known only from Prefetch'),
    ('no_command_lines', true, 'processes without a command line'),
    ('no_domain_controller', true, 'no domain controller log'),
    ('collected_controllers_only', true, 'other domain controllers can have more'),
    ('ntlm_names_no_server', true, 'NTLM checks do not name the server reached'),
    ('tickets_are_reused', true, 'one ticket can serve many logons'),
    ('service_account_host', true, 'a service account on an unnamed host'),
    ('ambiguous_name', true, 'a name that fits several hosts'),
    ('ambiguous_client', true, 'sessions that can be the same login'),
    ('hyper_v_host', true, 'logons from an unknown Hyper-V host'),
    ('unattributed_address', true, 'addresses of no known host'),
    ('address_conflict', true, 'an address that several hosts had at once'),
    ('address_held_by', true, 'the traced address was a known host''s'),
    ('address_lead', true, 'the traced address can be many machines'),
    ('other_name_asked', true, 'the host was asked for by another name'),
    ('computer_account_from', true, 'computer accounts from an unknown address'),
    ('account_like_computer', true, 'accounts named like a computer'),
    ('no_client_recorded', true, 'connections without a recorded client'),
    ('logoffs_without_start', true, 'logoffs without a recorded logon'),
    ('ssh_users_tried', true, 'SSH attempts with unknown users'),
    ('clock_skew', true, 'a clock that is behind'),
    ('several_computers', true, 'logs that name several computers'),
    ('hive_names_another', true, 'a SYSTEM hive that names another computer'),
    ('one_host_assumed', true, 'files without a computer name taken for this host''s'),
    ('former_names', true, 'an earlier name of the host'),
    ('source_notes', true, 'notes on files that were read'),
    ('unplaced_records', true, 'WMI records without a known process'),
    ('prefetch_covered', true, 'Prefetch runs that process records cover'),
    ('other_hosts', true, 'activity on other hosts that is left out')
),
k AS (
  SELECT trace, coalesce(_triage_host, '') AS host, coalesce(kind, '') AS kind,
         count(*) AS gaps, min(_ox_row) AS first_row
  FROM trace_gaps
  GROUP BY ALL
),
named AS (
  SELECT k.*, coalesce(known.is_info, false) AS is_info,
         -- A kind is a short word; more of a longer one is not read.
         coalesce(known.label, left(k.kind, 100)) AS label
  FROM k LEFT JOIN known ON known.kind = k.kind
)
SELECT trace, host,
       CASE WHEN bool_and(is_info) THEN 'info' ELSE 'amber' END AS severity,
       CAST(sum(gaps) AS BIGINT) AS gaps,
       count(*) AS kinds,
       to_json(list(label ORDER BY is_info, first_row)[1:5]) AS first_kinds
FROM named
GROUP BY trace, host
ORDER BY severity, min(first_row);
