---
title: "Rules"
---

Every built-in rule, its default, and the page that states its false-positive boundary.
`plut --list-rules` prints the severity, confidence, default, targets, CWE and name for
every rule; `plut --explain GB201` describes one. Custom rules have their own IDs and their
own [guide](/Plut/guides/custom-rules/).

| ID | Rule | Severity | Confidence | Targets | CWE | Default |
| --- | --- | --- | --- | --- | --- | --- |
| [GB000](/Plut/rules/gb000/) | file-not-analyzed | error | high | any | - | on |
| [GB101](/Plut/rules/gb101/) | client-value-reaches-authoritative-state | warning | high | roblox | 862 | on |
| [GB102](/Plut/rules/gb102/) | invoke-client | error | high | roblox | - | on |
| [GB103](/Plut/rules/gb103/) | client-value-crosses-a-module | warning | medium | roblox | 862 | on |
| [GB104](/Plut/rules/gb104/) | datastore-key-from-instance-name | warning | medium | roblox | - | on |
| [GB105](/Plut/rules/gb105/) | remote-arg-sets-humanoid-state | error | high | roblox | 862 | on |
| [GB106](/Plut/rules/gb106/) | authorization-by-player-name | warning | medium | roblox | - | off |
| [GB107](/Plut/rules/gb107/) | remote-arg-indexes-a-write | warning | medium | roblox | - | off |
| [GB108](/Plut/rules/gb108/) | instance-new-computed-class | warning | medium | roblox | - | off |
| [GB109](/Plut/rules/gb109/) | client-value-sets-transform | error | high | roblox | 862 | on |
| [GB110](/Plut/rules/gb110/) | untrusted-number-reaches-persistent-state | warning | medium | roblox | - | off |
| [GB111](/Plut/rules/gb111/) | unvalidated-instance-spoofing | warning | medium | roblox | 639 | off |
| [GB112](/Plut/rules/gb112/) | missing-server-rate-limit | warning | medium | roblox | 770 | off |
| [GB113](/Plut/rules/gb113/) | yield-before-state-commit | warning | medium | roblox | - | off |
| [GB114](/Plut/rules/gb114/) | unvalidated-utf8-and-table-bomb | warning | medium | roblox | - | off |
| [GB115](/Plut/rules/gb115/) | client-owned-character-state | warning | medium | roblox | - | off |
| [GB116](/Plut/rules/gb116/) | unbounded-blink-field-reaches-sink | warning | medium | roblox | - | off |
| [GB117](/Plut/rules/gb117/) | vehicle-remote-without-ownership | warning | high | roblox | 862 | off |
| [GB118](/Plut/rules/gb118/) | client-selected-instance-destroyed | warning | high | roblox | 639 | off |
| [GB201](/Plut/rules/gb201/) | loadstring-computed-string | error | high | any | 94 | on |
| [GB202](/Plut/rules/gb202/) | require-computed-id | warning | medium | any | 94 | on |
| [GB203](/Plut/rules/gb203/) | obfuscated-loadstring | error | high | any | 94 | off |
| [GB204](/Plut/rules/gb204/) | environment-access | warning | medium | any | 94 | off |
| [GB301](/Plut/rules/gb301/) | secret-in-client-code | error | high | roblox | 798 | on |
| [GB302](/Plut/rules/gb302/) | secret-sent-to-clients | error | high | roblox | 798 | on |
| [GB303](/Plut/rules/gb303/) | shared-module-touches-server-api | warning | medium | roblox | - | off |
| [GB304](/Plut/rules/gb304/) | plaintext-http-request | warning | medium | any | 319 | on |
| [GB306](/Plut/rules/gb306/) | get-service-computed-name | warning | medium | roblox | - | off |
| [GB307](/Plut/rules/gb307/) | data-model-destroyed | warning | medium | roblox | 400 | on |
| [GB308](/Plut/rules/gb308/) | string-growth-in-unbounded-loop | warning | medium | any | - | off |
| [GB309](/Plut/rules/gb309/) | process-receipt-not-idempotent | warning | medium | roblox | - | off |
| [GB401](/Plut/rules/gb401/) | connection-without-disconnect | warning | medium | any | - | off |
| [GB402](/Plut/rules/gb402/) | busy-loop-without-yield | warning | medium | any | - | off |
| [GB403](/Plut/rules/gb403/) | ignored-pcall-result | warning | medium | any | - | off |
| [GB404](/Plut/rules/gb404/) | find-first-child-without-check | warning | medium | roblox | - | off |
| [GB501](/Plut/rules/gb501/) | client-script-kicks-player | warning | medium | roblox | 863 | on |
| [GB502](/Plut/rules/gb502/) | executor-api-in-game-code | warning | medium | roblox | 506 | on |
| [GB503](/Plut/rules/gb503/) | fragile-client-detection | warning | medium | roblox | - | off |
| [GB504](/Plut/rules/gb504/) | client-script-hiding | warning | medium | roblox | - | off |
| [GB901](/Plut/rules/gb901/) | datastore-bypasses-keepblox | warning | medium | roblox | 862 | on |
| [GB902](/Plut/rules/gb902/) | blinkblox-client-field-becomes-authoritative | error | high | roblox | 639 | off |
| [GB903](/Plut/rules/gb903/) | process-receipt-bypasses-keepblox | warning | medium | roblox | 862 | on |
| [GB904](/Plut/rules/gb904/) | telemetry-payload-contains-secret | error | high | roblox | - | off |
| [GB905](/Plut/rules/gb905/) | client-value-written-to-keepblox-profile | warning | medium | roblox | 862 | off |
| [GB906](/Plut/rules/gb906/) | client-value-written-to-saved-profile | warning | medium | roblox | 862 | off |
| [GB910](/Plut/rules/gb910/) | client-event-without-rate | error | high | roblox | - | on |
| [GB911](/Plut/rules/gb911/) | idl-validation-disabled | error | high | roblox | - | on |
| [GB921](/Plut/rules/gb921/) | idl-and-code-disagree | warning | medium | roblox | - | on |
| [LNB001](/Plut/rules/lnb001/) | luneblox-command-injection | error | high | luneblox | 78 | on |
| [LNB002](/Plut/rules/lnb002/) | luneblox-path-traversal | error | high | luneblox | 22 | on |
| [LNB003](/Plut/rules/lnb003/) | luneblox-ssrf | error | high | luneblox | 918 | on |
| [LNB004](/Plut/rules/lnb004/) | luneblox-plaintext-transport | warning | high | luneblox | 319 | on |
| [LNB005](/Plut/rules/lnb005/) | luneblox-secret-logging | warning | high | luneblox | 532 | on |
| [LT001](/Plut/rules/lt001/) | lute-command-injection | error | high | lute | 78 | on |
| [LT002](/Plut/rules/lt002/) | lute-path-traversal | error | high | lute | 22 | on |
| [LT003](/Plut/rules/lt003/) | lute-ssrf | error | high | lute | 918 | on |
| [LT004](/Plut/rules/lt004/) | lute-plaintext-transport | warning | high | lute | 319 | on |
| [LT005](/Plut/rules/lt005/) | lute-secret-logging | warning | high | lute | 532 | on |

`GB` rules run on the `roblox` target unless the rule is runtime-agnostic. `LNB` rules run
on the `luneblox` target and `LT` rules on the `lute` target. A rule is skipped when the
project's targets do not include its own; `--list-rules` prints the targets of every
rule.

`PLUT_ALL_RULES=1 plut .` runs every built-in rule, including the opt-in ones.

Custom rules are project files under `.plut/rules/` and have their own IDs. They do
not appear in this table; see [Custom rules](/Plut/guides/custom-rules/).
