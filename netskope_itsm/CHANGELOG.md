# 2.6.0 (Requires minimum Cloud Exchange version 7.0.0 and minimum Netskope Provider version 1.7.0)
## Added
- Added support for pulling Page, Application, Audit, Infrastructure, Network and Client Status events (in addition to the existing Incident and Endpoint events), matching the event types supported by the CLS Netskope plugin.
- Added coordinated cleanup of the shared client status iterator so it is removed only once no Netskope plugin (CRE, CLS or CTO) is using it.

# 2.5.1 (Requires minimum Cloud Exchange version 7.0.0 and minimum Netskope Provider version 1.7.0)
## Fixed
- Fixed field data normalization so list/dict values (e.g. forensics_dlp_match_info) are stored as valid JSON string instead of a Python-literal string, allowing downstream consumers to JSON-parse them.

# 2.5.0
## Added
- Added support to resolve incidents on Netskope Tenant.

# 2.4.1
## Fixed
- Fixed handling of "Is empty" filters in alert/event queries.

# 2.4.0
## Added
- Added support for mapping custom status and severity fields.

# 2.3.0
## Added
- Added support for pulling forensics fields for DLP Incidents, To pull and ingest these fields update your Netskope Tenant version to 1.5.0 and CE version to 5.1.2.
- Added fields to download originalfile and subfile in Incident events.

# 2.2.1
## Added
- Added support of filtering using limited operators(LIKE, EQUALS TO) for complex data types.

# 2.2.0
## Changed
- Updated Netskope ITSM plugin to preserve data types while storing alerts/events.

# 2.1.0
## Added
- Added support for device and content alerts.

# 2.0.0
## Changed
- The Netskope ITSM plugin has been restructured and is now available in the Default repository.

# 1.0.0
## Added
- Initial release.
