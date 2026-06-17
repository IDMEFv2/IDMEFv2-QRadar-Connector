# Preparing the QRadar-IDMEFv2-GW Installable Package

This guide describes the minimum sequence of actions required to prepare the plugin for installation on QRadar.

## 1) Create the internal application zip

From the repository, go to the folder:

```text
Qradar-IDMEFv2-extension\extension_zip
```

Then compress only the files and folders contained inside it (not the `extension_zip` folder itself), using the name:

```text
QRadar-IDMEFv2-GW.zip
```

PowerShell example (to be run inside `extension_zip`):

```powershell
Remove-Item .\QRadar-IDMEFv2-GW.zip -ErrorAction SilentlyContinue
Compress-Archive -Path .\* -DestinationPath .\QRadar-IDMEFv2-GW.zip -Force
```

## 2) Update the package_size field

Read the size in bytes of the zip file you just created:

```powershell
(Get-Item .\QRadar-IDMEFv2-GW.zip).Length
```

Take the returned value and insert it into:

```text
Qradar-IDMEFv2-extension\manifest.txt
```

under the key:

```json
"package_size": ""
```

which becomes, for example:

```json
"package_size": "123456"
```

## 3) Create the final extension zip

Go to the folder:

```text
Qradar-IDMEFv2-extension
```

Compress only the contents of the folder (not the root `Qradar-IDMEFv2-extension` folder), and assign the final zip the same name:

```text
QRadar-IDMEFv2-GW.zip
```

PowerShell example (to be run inside `Qradar-IDMEFv2-extension`):

```powershell
Remove-Item .\QRadar-IDMEFv2-GW.zip -ErrorAction SilentlyContinue
Compress-Archive -Path .\* -DestinationPath .\QRadar-IDMEFv2-GW.zip -Force
```

At this point, the plugin is ready to be installed from Extensions Management in QRadar.

## Author customization (optional)

If you modify the code and want to redistribute the plugin with your own references, you can update the author/contact fields. This should not affect the technical behavior of the application.

Recommended files to update:

- `Qradar-IDMEFv2-extension\manifest.txt`
  - `"authored_by"`
  - `"authored_by_email"`
- `Qradar-IDMEFv2-extension\README.md`
  - Application Details table: Author, Contact
- `Qradar-IDMEFv2-extension\extension_zip\app\__init__.py`
  - `__author__` variable

## Other sections to review in case of fork/rebrand

If, in addition to the author, you want to create a variant with a different identity (product name or new distribution), also consider consistently updating:

- `Qradar-IDMEFv2-extension\extension.xml`
  - `name`, `description`, `id`, `image_repo`
  - zip path in `application_zip/filedata` and `zip_source_file_path`
- `Qradar-IDMEFv2-extension\extension_zip\manifest.json`
  - `name`, `description`, `version`, `uuid`
- `Qradar-IDMEFv2-extension\manifest.txt`
  - `extension_name`, `extension_long_description`, `version`

Note: changes to name/id/uuid are related to package identification and packaging; if they are not managed consistently, they may cause installation or update issues.
