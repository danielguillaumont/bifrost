# Stratus Red Team

`stratus-aws.json` holds CloudTrail records from
[Stratus Red Team](https://github.com/DataDog/stratus-red-team) (`docs/detonation-logs`)
at the commit recorded in the file: what AWS logged when each technique was really run.
Bifröst uses them as an outside test for Muninn (`bifrost valkyrie`).

The data is licensed under the Apache License, Version 2.0
(https://www.apache.org/licenses/LICENSE-2.0). Bifröst changed it: only the fields a
detection can read are kept, and the operator's name and email, access key ids, SSH
keys, certificates, tokens and AI model ids are removed or replaced.
`scripts/refresh_stratus.py` regenerates it.

Upstream NOTICE:

```
Stratus Red Team
Copyright 2021-Present Datadog, Inc.

This product includes software developed at Datadog (<https://www.datadoghq.com/).>
```
