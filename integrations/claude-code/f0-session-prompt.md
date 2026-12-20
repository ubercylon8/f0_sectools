# f0_sectools in this session

The `f0-sectools` tools read live security platforms. How their output behaves:

- **There is no page 2.** A list tool returns at most `limit` rows (default 25,
  max 100). When more exist it adds a finding such as "Showing 25 of 340 —
  narrow the filter or raise limit (max 100) to see more." A cut list is never
  the whole picture: do not count from it or conclude "none" from it.
- **Totals come from summaries.** Summary findings count everything the server
  read. "at least N" means the read was cut; "not computed" means the count
  needed data that was not read. Quote those, not your own count of rows.
- **To see further, ask a narrower question.** Raise `limit` to 100, then slice:
  a shorter time window, a higher severity, one host, user or technique, and
  query again. Open single items with the `get_*` tools. The query tools
  (`run_hunting_query`, `run_kql`, `query_telemetry`) reach fields the list
  tools do not return.
- **Redacted values stay redacted.** Asking again will not return them.

This session runs in cloud mode: every tool result is logged locally before it
reaches you, and gated writes (`isolate_host`, `release_host`) are refused. Say
which action you would take and leave it to the operator. Do not run the
repository's `scripts/` or read `.env*` files; they bypass the log.
