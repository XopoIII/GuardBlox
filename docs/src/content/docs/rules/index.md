---
title: "Rules"
---

Every built-in rule, its default, and the page that states its false-positive boundary.
`plut --list-rules` prints the severity, confidence, default, CWE and name for every rule;
`plut --explain GB201` describes one. Custom rules have their own IDs and their own
[guide](/Plut/guides/custom-rules/).

| ID | Rule | Severity | Default |
| --- | --- | --- | --- |
| [GB000](/Plut/rules/gb000/) | file-not-analyzed | error | on |
| [GB101](/Plut/rules/gb101/) | client-value-reaches-authoritative-state | warning | on |
| [GB102](/Plut/rules/gb102/) | invoke-client | error | on |
| [GB103](/Plut/rules/gb103/) | client-value-crosses-a-module | warning | on |
| [GB104](/Plut/rules/gb104/) | datastore-key-from-instance-name | warning | on |
| [GB105](/Plut/rules/gb105/) | remote-arg-sets-humanoid-state | error | on |
| [GB106](/Plut/rules/gb106/) | authorization-by-player-name | warning | off |
| [GB107](/Plut/rules/gb107/) | remote-arg-indexes-a-write | warning | off |
| [GB108](/Plut/rules/gb108/) | instance-new-computed-class | warning | off |
| [GB109](/Plut/rules/gb109/) | client-value-sets-transform | error | on |
| [GB110](/Plut/rules/gb110/) | untrusted-number-reaches-persistent-state | warning | off |
| [GB111](/Plut/rules/gb111/) | unvalidated-instance-spoofing | warning | off |
| [GB112](/Plut/rules/gb112/) | missing-server-rate-limit | warning | off |
| [GB113](/Plut/rules/gb113/) | yield-before-state-commit | warning | off |
| [GB114](/Plut/rules/gb114/) | unvalidated-utf8-and-table-bomb | warning | off |
| [GB115](/Plut/rules/gb115/) | client-owned-character-state | warning | off |
| [GB116](/Plut/rules/gb116/) | unbounded-blink-field-reaches-sink | warning | off |
| [GB117](/Plut/rules/gb117/) | vehicle-remote-without-ownership | warning | off |
| [GB118](/Plut/rules/gb118/) | client-selected-instance-destroyed | warning | off |
| [GB201](/Plut/rules/gb201/) | loadstring-computed-string | error | on |
| [GB202](/Plut/rules/gb202/) | require-computed-id | warning | on |
| [GB203](/Plut/rules/gb203/) | obfuscated-loadstring | error | off |
| [GB204](/Plut/rules/gb204/) | environment-access | warning | off |
| [GB301](/Plut/rules/gb301/) | secret-in-client-code | error | on |
| [GB302](/Plut/rules/gb302/) | secret-sent-to-clients | error | on |
| [GB303](/Plut/rules/gb303/) | shared-module-touches-server-api | warning | off |
| [GB304](/Plut/rules/gb304/) | plaintext-http-request | warning | on |
| [GB306](/Plut/rules/gb306/) | get-service-computed-name | warning | off |
| [GB307](/Plut/rules/gb307/) | data-model-destroyed | warning | on |
| [GB308](/Plut/rules/gb308/) | string-growth-in-unbounded-loop | warning | off |
| [GB309](/Plut/rules/gb309/) | process-receipt-not-idempotent | warning | off |
| [GB401](/Plut/rules/gb401/) | connection-without-disconnect | warning | off |
| [GB402](/Plut/rules/gb402/) | busy-loop-without-yield | warning | off |
| [GB403](/Plut/rules/gb403/) | ignored-pcall-result | warning | off |
| [GB404](/Plut/rules/gb404/) | find-first-child-without-check | warning | off |
| [GB501](/Plut/rules/gb501/) | client-script-kicks-player | warning | on |
| [GB502](/Plut/rules/gb502/) | executor-api-in-game-code | warning | on |
| [GB503](/Plut/rules/gb503/) | fragile-client-detection | warning | off |
| [GB504](/Plut/rules/gb504/) | client-script-hiding | warning | off |
| [GB901](/Plut/rules/gb901/) | datastore-bypasses-keepblox | warning | on |
| [GB902](/Plut/rules/gb902/) | blinkblox-client-field-becomes-authoritative | error | off |
| [GB903](/Plut/rules/gb903/) | process-receipt-bypasses-keepblox | warning | on |
| [GB904](/Plut/rules/gb904/) | telemetry-payload-contains-secret | error | off |
| [GB905](/Plut/rules/gb905/) | client-value-written-to-keepblox-profile | warning | off |
| [GB906](/Plut/rules/gb906/) | client-value-written-to-saved-profile | warning | off |
| [GB910](/Plut/rules/gb910/) | client-event-without-rate | error | on |
| [GB911](/Plut/rules/gb911/) | idl-validation-disabled | error | on |
| [GB921](/Plut/rules/gb921/) | idl-and-code-disagree | warning | on |
| [LNB001](/Plut/rules/lnb001/) | luneblox-command-injection | error | on |
| [LNB002](/Plut/rules/lnb002/) | luneblox-path-traversal | error | on |
| [LNB003](/Plut/rules/lnb003/) | luneblox-ssrf | error | on |
| [LNB004](/Plut/rules/lnb004/) | luneblox-plaintext-transport | warning | on |
| [LNB005](/Plut/rules/lnb005/) | luneblox-secret-logging | warning | on |
| [LT001](/Plut/rules/lt001/) | lute-command-injection | error | on |
| [LT002](/Plut/rules/lt002/) | lute-path-traversal | error | on |
| [LT003](/Plut/rules/lt003/) | lute-ssrf | error | on |
| [LT004](/Plut/rules/lt004/) | lute-plaintext-transport | warning | on |
| [LT005](/Plut/rules/lt005/) | lute-secret-logging | warning | on |

`GB` rules run on the `roblox` target unless the rule is runtime-agnostic. `LNB` rules run
on the `luneblox` target and `LT` rules on the `lute` target. A rule is skipped when the
project's targets do not include its own; `--list-rules` prints the targets of every
rule.

`PLUT_ALL_RULES=1 plut .` runs every built-in rule, including the opt-in ones.

Custom rules are project files under `.plut/rules/` and have their own IDs. They do
not appear in this table; see [Custom rules](/Plut/guides/custom-rules/).