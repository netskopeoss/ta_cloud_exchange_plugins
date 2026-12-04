# 2.4.0 (Required minimum CE version for this is 6.1.0)
## Added
- Added support for selecting the ingestion format (ECS or JSON) from the plugin configuration.
- Added support for invoking mapping validation separately.
- Added support for nested JSON fields in ECS and JSON transformation.
- Added resolution for the error logs.
- Added missing validation for the "json" taxonomy in JSON format mappings.

## Fixed
- Fixed handling of zero, empty, and default field values in mappings.
- Fixed JSON format subtype lookups so unmapped subtypes are skipped instead of failing the entire batch.
- Fixed ingestion reporting as successful when server delivery fails.

# 2.3.0
## Fixed
- Bug Fixes and socket connection handling.

# 2.2.0
## Added
- Added support for the endpoint event type. To pull and ingest this event type update your CE version to 5.1.0.
## Fixed
- Bug Fixes.

# 2.1.0
## Fixed
- Fixed performance issues.

## Added
- Added support for CTEP, Remediation and Watchlist alerts.
- Added support for Incident events.
- Added support for Netskope's 1.17.2 integration on Elastic.

# 2.0.1
## Added
- Added Validation for Server Address.
## Changed
- Updated plugin description.

# 2.0.0
## Added
- Added support to sent raw data to the SIEM Platform.

# 1.1.1
## Fixed
- Fixed incompatible format of data received in the alert.

# 1.1.0
## Changed
- Removed valid extension from plugin configuration.
- Updated mapping file with transformation fields.

# 1.0.0
## Added
- Initial release.