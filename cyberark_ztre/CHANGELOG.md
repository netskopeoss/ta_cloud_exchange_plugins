# 2.0.0 (Requires minimum Cloud Exchange version 6.1.0)
## Added
- Added configurable support for pulling all additional attributes of users, with their types, in the 'Users' entity.
- Added the 'Add/Remove Additional Attribute Value' action.
- Added revert support for the 'Add to Role' and 'Remove from Role' actions.
- Added resolutions to the error logs.

## Changed
- Rebranded the plugin from CyberArk to Palo Alto Networks IDIRA.
- Updated the action parameters.
- Updated the 'Risk Level Rank' field type from String to Number.
- Updated the required fields of the 'Users' entity to 'User ID' and 'Email'. 'Username' is now optional.
- Renamed the 'Status Enum (Localized Status)' field to 'Status Enum', as it holds the status code, not the localized status.
## Removed
- Removed the 'Netskope Normalized Score' field.

# 1.0.0
## Added
- Initial release.
