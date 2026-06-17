# QRadar-IDMEFv2-GW

A QRadar application that acts as a gateway between IBM QRadar and the IDMEFv2 (Intrusion Detection Message Exchange Format v2) standard.

## Overview

QRadar-IDMEFv2-GW enables QRadar to produce and forward security events in the IDMEFv2 format, facilitating interoperability with other security tools and platforms that support the standard.

The application exposes an embedded console (IDMEFv2 Console) accessible directly from the QRadar UI, allowing administrators to monitor and manage IDMEFv2 event flow.

## Requirements

- IBM QRadar 7.4.0 or later (minimum tested version: `2021.6.7.20230822112654`)
- QRadar App Framework base image: `qradar-app-base:4.0.9`
- Memory: 200 MB

## Installation

1. Log in to your QRadar console as an administrator.
2. Navigate to **Admin > Extensions Management**.
3. Click **Add** and upload the `.zip` extension file.
4. Follow the on-screen installation steps.

Once installed, the **IDMEFv2 Console** area will appear in the QRadar navigation menu.

## Features

- Receives QRadar offenses and events and converts them to IDMEFv2 format.
- Provides a web-based dashboard accessible from the QRadar UI.
- Runs as a single-instance, multitenancy-safe application.

## Application Details

| Property | Value |
|---|---|
| App name | `QRadar-IDMEFv2-GW` |
| Version | `1.0.0` |
| UUID | `f0d6e8b2-57a1-4d43-a62e-9d2c206d203a` |
| Service port | `5000` |
| Author | Elmi SRL |
| Contact | marco_compagno@elmisoftware.com |

## License

This project is licensed under the Apache License 2.0. See the [LICENSE](LICENSE) file for details.
