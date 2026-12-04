---
title: "Rules"
---

Every built-in rule, its default, and the page that states its false-positive boundary.
Custom rules have their own IDs and their own [guide](/GuardBlox/guides/custom-rules/).

| ID | Rule | Severity | Default |
| --- | --- | --- | --- |
| [GB000](/GuardBlox/rules/gb000/) | file-not-analyzed | error | on |
| [GB101](/GuardBlox/rules/gb101/) | client-value-reaches-authoritative-state | warning | on |
| [GB102](/GuardBlox/rules/gb102/) | invoke-client | error | on |
| [GB103](/GuardBlox/rules/gb103/) | client-value-crosses-a-module | warning | on |
| [GB104](/GuardBlox/rules/gb104/) | datastore-key-from-instance-name | warning | on |
| [GB105](/GuardBlox/rules/gb105/) | remote-arg-sets-humanoid-state | error | on |
| [GB106](/GuardBlox/rules/gb106/) | authorization-by-player-name | warning | off |
| [GB107](/GuardBlox/rules/gb107/) | remote-arg-indexes-a-write | warning | off |
| [GB108](/GuardBlox/rules/gb108/) | instance-new-computed-class | warning | off |
| [GB109](/GuardBlox/rules/gb109/) | client-value-sets-transform | error | on |
| [GB110](/GuardBlox/rules/gb110/) | untrusted-number-reaches-persistent-state | warning | off |
| [GB111](/GuardBlox/rules/gb111/) | unvalidated-instance-spoofing | warning | off |
| [GB112](/GuardBlox/rules/gb112/) | missing-server-rate-limit | warning | off |
| [GB113](/GuardBlox/rules/gb113/) | yield-before-state-commit | warning | off |
| [GB114](/GuardBlox/rules/gb114/) | unvalidated-utf8-and-table-bomb | warning | off |
| [GB115](/GuardBlox/rules/gb115/) | client-owned-character-state | warning | off |
| [GB116](/GuardBlox/rules/gb116/) | unbounded-blink-field-reaches-sink | warning | off |
| [GB117](/GuardBlox/rules/gb117/) | vehicle-remote-without-ownership | warning | off |
| [GB118](/GuardBlox/rules/gb118/) | client-selected-instance-destroyed | warning | off |
| [GB201](/GuardBlox/rules/gb201/) | loadstring-computed-string | error | on |
| [GB202](/GuardBlox/rules/gb202/) | require-computed-id | warning | on |
| [GB203](/GuardBlox/rules/gb203/) | obfuscated-loadstring | error | off |
| [GB204](/GuardBlox/rules/gb204/) | environment-access | warning | off |
| [GB301](/GuardBlox/rules/gb301/) | secret-in-client-code | error | on |
| [GB302](/GuardBlox/rules/gb302/) | secret-sent-to-clients | error | on |
| [GB303](/GuardBlox/rules/gb303/) | shared-module-touches-server-api | warning | off |
| [GB304](/GuardBlox/rules/gb304/) | plaintext-http-request | warning | on |
| [GB306](/GuardBlox/rules/gb306/) | get-service-computed-name | warning | off |
| [GB307](/GuardBlox/rules/gb307/) | data-model-destroyed | warning | on |
| [GB308](/GuardBlox/rules/gb308/) | string-growth-in-unbounded-loop | warning | off |
| [GB309](/GuardBlox/rules/gb309/) | process-receipt-not-idempotent | warning | off |
| [GB401](/GuardBlox/rules/gb401/) | connection-without-disconnect | warning | off |
| [GB402](/GuardBlox/rules/gb402/) | busy-loop-without-yield | warning | off |
| [GB403](/GuardBlox/rules/gb403/) | ignored-pcall-result | warning | off |
| [GB404](/GuardBlox/rules/gb404/) | find-first-child-without-check | warning | off |
| [GB501](/GuardBlox/rules/gb501/) | client-script-kicks-player | warning | on |
| [GB502](/GuardBlox/rules/gb502/) | executor-api-in-game-code | warning | on |
| [GB503](/GuardBlox/rules/gb503/) | fragile-client-detection | warning | off |
| [GB504](/GuardBlox/rules/gb504/) | client-script-hiding | warning | off |
| [GB901](/GuardBlox/rules/gb901/) | datastore-bypasses-keepblox | warning | on |
| [GB902](/GuardBlox/rules/gb902/) | blinkblox-client-field-becomes-authoritative | error | off |
| [GB903](/GuardBlox/rules/gb903/) | process-receipt-bypasses-keepblox | warning | on |
| [GB904](/GuardBlox/rules/gb904/) | telemetry-payload-contains-secret | error | off |
| [GB905](/GuardBlox/rules/gb905/) | client-value-written-to-keepblox-profile | warning | off |
| [GB906](/GuardBlox/rules/gb906/) | client-value-written-to-saved-profile | warning | off |
| [GB910](/GuardBlox/rules/gb910/) | client-event-without-rate | error | on |
| [GB911](/GuardBlox/rules/gb911/) | idl-validation-disabled | error | on |
| [GB921](/GuardBlox/rules/gb921/) | idl-and-code-disagree | warning | on |

`GUARDBLOX_ALL_RULES=1 guardblox .` runs every built-in rule, including the opt-in ones.

Custom rules are project files under `.guardblox/rules/` and have their own IDs. They do
not appear in this table; see [Custom rules](/GuardBlox/guides/custom-rules/).