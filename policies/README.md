# Policy examples

Starting points you can copy and edit. Validate anything you change before use:

```bash
python -m mcp_firewall --config policies/generic-readonly.yml --check
```

## generic-readonly.yml

Allow by name prefix for the common read verbs (`read_`, `list_`, `get_`, `search_`, `describe_`, `show_`, `status_`, `query_`, `fetch_`, `find_`), deny the mutating and exec verbs by prefix. `default: deny`, 120 calls per minute. Use it when you have not read the server's tool list yet, then trim the allow list to the tools you actually want.

## tia-portal-readonly.yml

For the [TIA Portal Openness MCP server](https://github.com/bulaofen0036-coder/TIA_Portal_Openness_MCP) (239 tools, created 2026-05-14, MIT). That server can create projects, generate PLC and WinCC Unified code, compile, and call `DownloadToPlc` to push a program to a live CPU. This policy allows the read side (`Get*`, `Describe*`, `List*`, `TraceTagCause`, attach and open) and denies `DownloadToPlc`, `SetWatchTableModifyValue`, `GoOnline` and every mutation verb. 60 calls per minute.

The deny list is written so that it still holds if someone later widens `allow` to `*`.

Notes:

- Denied calls return `-32001` and never reach the server. The audit log still records them.
- `tools/list` is passed through, so the agent can see the write tools even though it cannot call them.
- This is a process boundary, not a sandbox. The TIA Portal process itself still runs with whatever Windows rights the server has.
