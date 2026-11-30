# 2.1.0 (Required minimum CE version for this is 7.0.0)
## Added
- Added support for IPv4 CIDR and IPv6 CIDR IOCs.
- Added the 'Source Type' configuration parameter to pull IOC(s) from a file in a private GitHub or Gitea repository using an Access Token.
- Added the 'Gitea Parsing Method' configuration parameter. 'IOC Records (JSON)' reads a JSON array of IOC records (value, type, severity, comment, reputation, tags, firstSeen, lastSeen, expiresAt and extendedInformation). 'Pattern Extraction' uses the existing extraction logic.
- Added the 'Enable Tagging' configuration parameter for Gitea sources. Select 'No' to ignore the 'tags' field of IOC records, so no tags are applied or created in CE. Defaults to 'Yes'.
- Added the 'Use CE Proxy' configuration parameter. Select 'No' to connect directly, without the proxy configured in CE, for example to reach an internal Gitea server. Defaults to 'Yes'.
## Changed
- Redirects are not followed and a request timeout is applied for private repository sources.
- Renamed the 'Website URL' configuration parameter to 'URL'.

# 2.0.0
## Added
- Added support for File Type (JSON, XML, HTML, Plain Text).
- Added support for IOC(s) Retraction.

# 1.2.0
## Fixed
- The pull functionality now includes an option to choose whether to extract only the domain name or use the full URL. For example, if the URL is google.com/abc/xyz, selecting Yes will extract only the domain google.com, while selecting No will retain the full URL google.com/abc/xyz. This setting is applicable only when the indicator type 'URL' is selected in the 'Type of Threat Data to Pull' configuration parameter.

# 1.1.1
## Fixed
- Fixed Bugs in Pull Functionality.

# 1.1.0
## Changed
- Renamed plugin from 'External Website' to 'Web Page IOC Scraper'.
## Added
- Added support to bifurcate the URL by types (Domain, IPv4, IPv6) starting from CE v5.0.1.

# 1.0.0
## Added
- Initial release.