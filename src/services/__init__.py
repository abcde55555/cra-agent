"""CRA-AGENT Services Package.

Service-layer entry points the dashboard and the agent call into:
`PipelineRunner` for the full workflow and `RepoScanner` for scanners only.

`euvd_scheduler` used to live here, exporting a background sync service. Nothing
ever started it — no entry point called `start_euvd_scheduler`, and the sync
interval it read configured a job that never ran — so it was removed along with
the settings that only it consumed.
"""
