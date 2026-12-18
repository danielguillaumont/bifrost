# pathfinding.cloud

`pathfinding-aws.json` is a selection of fields from the AWS paths in
[pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud) at the commit
recorded in the file. Bifröst uses it as an outside answer key for Frigg (`bifrost einherjar`).

The data is licensed under the Apache License, Version 2.0
(https://www.apache.org/licenses/LICENSE-2.0). Bifröst kept only the fields it
needs (id, name, category, services, required permissions, admin prerequisites,
parent) and did not otherwise change them. `scripts/refresh_pathfinding.py` regenerates it.

Upstream NOTICE:

```
Datadog pathfinding.cloud
Copyright 2025-Present Datadog, Inc.

This product includes software developed at Datadog (https://www.datadoghq.com/).
```
