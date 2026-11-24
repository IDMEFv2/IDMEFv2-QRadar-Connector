# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Dynamic QRadar category resolution flow based on low-level and high-level category API endpoints.
- Persistent category cache to avoid repeating category resolution calls for already known categories.
- UI button to clear category cache on demand.
- Dedicated static category mapping file used to convert QRadar high-level categories into IDMEFv2 categories.
- `Ref` field on generated alerts, linking back to the originating QRadar offense.
- `Type` field and `ext-Category`/`ext-Method` fields on the `Analyzer` object.
- Support for multiple destination targets per offense.
- UI button to clear the local offense-to-alert history mapping, so the next update to an offense is treated as new.
- Confirmation prompt on the category cache and alert history clear actions, to prevent accidental clicks.
- QRadar API token (`SEC` header) support, stored encrypted; when set it takes priority over username and password, which become optional.
- "Static Analyzer / Sensor values" section in Settings: name, hostname and IP for Analyzer and Sensor plus QRadar version; when enabled, `/api/system/servers` and `/api/config/deployment/hosts` are not called, so a non-admin read-only token can be used. Analyzer and Sensor IDs are stable in this mode.
- "Clear QRadar token" and "Clear QRadar credentials" options in Settings.
- Polling stop message on authentication errors now reports the HTTP status and the URL.

### Changed
- IDMEFv2 Category values are now resolved from offense categories instead of using fixed hardcoded values.
- AltCategory is now populated from original QRadar offense category strings.
- IDMEFv2 alert `Version` updated from `2.D.V08-Dev` to `2.D.V09`.
- Category names aligned with V09 (`Operational.PolicyViolation`, `Operational.ProcessFailure`); the category cache must be cleared after upgrading.
- Status `Reported` replaced by `Obsolete` (V09).
- `Ref` now links to the offense summary page of the QRadar console instead of the REST API URL.
- `Cause` is set to `Malicious`.
- Optional fields without a value are omitted from the alert instead of being sent empty.
- `Model` is `IBM Qradar` when the QRadar version is not available.
- `Source` and `Target` entries now use the hostname and username reported by QRadar instead of static placeholder values.

### Removed
- `Target` fallback to `0.0.0.0`: `Target` is omitted when the offense has no destination address.
- `Name` is no longer required on `Analyzer` and `Sensor` (V09).
- `OrganisationName` and `OrganisationId` are no longer emitted by the connector; they are expected to be enriched downstream by the gateway.

## [1.0.0] - 2026-05-07

### Added
- Initial release of QRadar-IDMEFv2-GW.
- IDMEFv2 Console area integrated in the QRadar navigation menu.
- IDMEF service running on port 5000 with a dashboard endpoint.
- Support for QRadar App Framework base image `qradar-app-base:4.0.9`.
