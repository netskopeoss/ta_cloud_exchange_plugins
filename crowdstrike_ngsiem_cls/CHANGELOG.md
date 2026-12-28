# 1.1.0 (Requires minimum Cloud Exchange version 6.1.0)
## Added
- Added support for sharing WebTx data.
- Added support for the Device and Content alert subtypes and the Client Status event subtype.
- Added support for selecting a field inside a nested object in the mapping file, for example `host_info.device`.

## Changed
- The Log Source Identifier is no longer mandatory. When it is left empty, the logs are ingested without the `#ce_log_source_identifier` field.
- Logs are now sent in requests of at most 5000 events and 5 MB, and a log larger than 1 MB is skipped.
- Skipped and rejected logs are no longer counted as ingested, and a retry does not resend the logs already ingested.
- Updated the log messages and error resolutions.

## Fixed
- Fixed logs without a timestamp being dropped.
- Fixed the handling of rate limit and server error retries.

# 1.0.0
## Added
- Initial release.
