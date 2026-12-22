# 2.0.0 (Requires minimum Cloud Exchange version 6.1.0)
## Added
- Added support for Pull and Push Retraction
- Added support for pulling IP, Domain and URL from Cortex XDR cases
- Added support for continuing data pull from a failed page using sub checkpoint
- Added support for sharing URL type IOC to Cortex XDR

## Changed
- Updated the Data pull from older Alerts/Events to Cases API.

## Fixed
- An all-zero SHA256 value is no longer pulled.
- Push no longer reports success for indicators that Cortex XDR rejects with a validation error.
- Fixed an error while creating tags (undefined log prefix).

## Removed
- Removed support for storing MD5 since Cortex XDR does not provide MD5 values from case artifacts.

# 1.0.0
## Added
- Initial Release.
