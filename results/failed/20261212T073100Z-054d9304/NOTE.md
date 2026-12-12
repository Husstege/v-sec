# Failed hardware attempt, role keys (docs/ROLE_KEYS_PROTOCOL.md), 12 December 2026

Run `20261212T073100Z-054d9304`, hardware arm, on the user's Windows PC at commit `ae60169`, started with
`Start-Rolsleutels.cmd`. Stopped in phase `R10_R2` with
`ClientError: (ERR.OTHER_ERROR, OSError(22, 'De bewerking is geannuleerd door de gebruiker', ...))`; exit code 1.

What happened, from the console output the user pasted: registration of the role keys A and B, the wrapping prfs,
R4 and R6, the approver's registration on key A and the start of the server process with both role keys all went
through. At the task approval both keys were still plugged in, as the previous instruction had asked. The Windows
dialog does not say which key it wants; the operator touched key B, the approver's credential is on key A, and Windows
reported the operation as cancelled. Nothing was released.

Cause: the script's instructions, not the design. Fix in the next commit: every approval first asks to leave ONLY key A
in; R4 and R6 ask for one key at a time; the server process says on the console, before each role's prompt, which key
to insert and whether to cancel. The run folder stays on the user's PC; it is not a measurement and gets no evidence
number.
