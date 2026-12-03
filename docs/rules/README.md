# Rules

Every rule, its default, and the page that states its false-positive boundary.

| ID | Rule | Severity | Default |
| --- | --- | --- | --- |
| [GB000](GB000.md) | file-not-analyzed | error | on |
| [GB101](GB101.md) | client-value-reaches-authoritative-state | warning | on |
| [GB102](GB102.md) | invoke-client | error | on |
| [GB103](GB103.md) | client-value-crosses-a-module | warning | on |
| [GB104](GB104.md) | datastore-key-from-instance-name | warning | on |
| [GB105](GB105.md) | remote-arg-sets-humanoid-state | error | on |
| [GB106](GB106.md) | authorization-by-player-name | warning | off |
| [GB107](GB107.md) | remote-arg-indexes-a-write | warning | off |
| [GB201](GB201.md) | loadstring-computed-string | error | on |
| [GB202](GB202.md) | require-computed-id | warning | on |
| [GB203](GB203.md) | obfuscated-loadstring | error | off |
| [GB204](GB204.md) | environment-access | warning | off |
| [GB301](GB301.md) | secret-in-client-code | error | on |
| [GB302](GB302.md) | secret-sent-to-clients | error | on |
| [GB303](GB303.md) | shared-module-touches-server-api | warning | off |
| [GB304](GB304.md) | plaintext-http-request | warning | on |
| [GB306](GB306.md) | get-service-computed-name | warning | off |
| [GB307](GB307.md) | data-model-destroyed | warning | on |
| [GB308](GB308.md) | string-growth-in-unbounded-loop | warning | off |
| [GB309](GB309.md) | process-receipt-not-idempotent | warning | off |
| [GB401](GB401.md) | connection-without-disconnect | warning | off |
| [GB402](GB402.md) | busy-loop-without-yield | warning | off |
| [GB403](GB403.md) | ignored-pcall-result | warning | off |
| [GB404](GB404.md) | find-first-child-without-check | warning | off |
| [GB901](GB901.md) | datastore-bypasses-keepblox | warning | on |
| [GB903](GB903.md) | process-receipt-bypasses-keepblox | warning | on |
| [GB904](GB904.md) | telemetry-payload-contains-secret | error | off |
| [GB910](GB910.md) | client-event-without-rate | error | on |
| [GB911](GB911.md) | idl-validation-disabled | error | on |
| [GB921](GB921.md) | idl-and-code-disagree | warning | on |

`GUARDBLOX_ALL_RULES=1 guardblox .` runs every rule, including the opt-in ones.
