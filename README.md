# 🌈 Bifröst

**How a hospital's scans get to the cloud safely, and the Norse gods who keep it running.**

[**Visit the website**](https://danielguillaumont.github.io/bifrost/) · [**See the live dashboard**](https://danielguillaumont.github.io/bifrost/dashboard.html)

[![The Bifröst website: a rainbow bridge between a hospital and the Azure cloud](docs/website.png)](https://danielguillaumont.github.io/bifrost/)

## The idea in 30 seconds

When you get a CT scan, the images go into a system called a **PACS** (Picture Archiving and Communication System). Radiologists open the PACS to read your scan. More and more hospitals now run their PACS **in the cloud** instead of in a server room down the hall.

Bifröst is a tiny, working version of that, told as a Norse myth:

- 🏥 **Midgard** is the hospital. It has scanners and a booking system.
- 🌈 **Bifröst**, the rainbow bridge, is the secure connection (a VPN) between the hospital and the cloud.
- ☁️ **Asgard** is Microsoft Azure, where the PACS lives.

A crew of gods keeps Asgard running. Each god does one real job of a cloud engineer:

| | God | In the myth | The real job |
|---|---|---|---|
| 🛡️ | **Heimdall** | Guards the bridge, sees everything | **Security audit**: finds risky settings in Azure and writes the fix |
| 🐦‍⬛ | **Huginn & Muninn** | Odin's ravens, fly out every morning | **Monitoring**: checks every server's health |
| 🍎 | **Iðunn** | Her apples keep the gods young | **Patching**: keeps software up to date without downtime |
| 💧 | **Mímir** | His well remembers everything | **Backups**: copies all the data, with checksums |
| 🔥 | **Ragnarök** | The end of the world | **Disaster drill**: deletes everything, then proves it can be restored |
| 📯 | **Gjallarhorn** | Heimdall's horn, sounds the alarm | **Incidents**: turns every emergency into a clear update for the hospital |
| 👁️ | **Hliðskjálf** | Odin's throne, sees all realms | **The dashboard** |

## Try it (2 minutes)

You need Python 3.11 or newer.

```bash
python -m venv .venv
.venv/Scripts/pip install -e .        # on Mac/Linux: .venv/bin/pip
.venv/Scripts/bifrost demo
```

The whole story runs in about 10 seconds and writes the dashboard to `runtime/reports/hlidskjalf.html`:

[![The dashboard: hospital on the left, Azure on the right, the rainbow bridge in between](docs/dashboard.png)](https://danielguillaumont.github.io/bifrost/dashboard.html)

## What actually happens

1. The hospital creates five fake patients (named after the first humans in Norse myth), their scans and their exam orders.
2. The bridge opens. Real medical-imaging traffic crosses it: **DICOM** for images, **HL7** for orders.
3. The PACS matches each order to its images and flags the ones that don't match.
4. Mímir takes a backup. Then one more scan arrives.
5. The ravens find a disk that's almost full and a certificate about to expire.
6. Heimdall finds security problems that were planted on purpose. For example, remote desktop is open to the whole internet, and a guest named Loki can edit production.
7. Iðunn finds an out-of-date database server and plans a safe way to patch it.
8. Gjallarhorn writes an incident note for every emergency.
9. **Ragnarök**: all the data is deleted and restored from backup. Everything comes back except the scan that arrived *after* the backup. That gap is called **RPO**, and now you've seen it happen.

## Real or pretend?

| ✅ Really runs | 🎭 Simulated |
|---|---|
| Medical-imaging network traffic (DICOM and HL7) | The Azure account: a realistic copy with problems added on purpose |
| Storing, backing up, deleting and restoring the data | Server health numbers (disk, CPU, certificates) |
| Azure infrastructure code (Bicep) that compiles | Nothing is deployed, because cloud servers cost money |
| A PowerShell health check for any Windows machine | |

All patients, hospitals, people and accounts are made up. No real patient data is used anywhere.

## For the curious

| Folder | What's inside |
|---|---|
| `src/bifrost/` | One Python file per god |
| `infra/` | Bicep code for the Azure side: network, VPN, storage, Key Vault, monitoring, backup vault, servers |
| `infra/kql/` | Monitoring queries for Azure Log Analytics |
| `estate/` | The simulated Azure account |
| `scripts/` | PowerShell: a Windows health check, and an exporter that lets Heimdall audit a *real* Azure account |
| `tests/` | 12 automated tests |
| `site/` | The website |

Built as a hands-on way to learn cloud operations for healthcare imaging.
