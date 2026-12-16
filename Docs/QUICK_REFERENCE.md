# GuardianBridge · Radio and operator quick reference

**Version 1.6 · December 15, 2026**  
Send one direct message at a time to the gateway. Use the number shown after **#** on an incident alert.

## From a member’s radio

| What you need | What to send | What happens |
|---|---|---|
| Request help | `SOS` followed by a brief message and location | The gateway contacts responders. A repeat updates the same live incident. |
| Request a specific responder group | `SOSM`, `SOSF` or `SOSP` followed by details | Routes to the medical, fire or police group configured by the community. |
| Answer an SOS check-in | `OK`, `Y` or `YES` | The check-in timer resets. Your SOS stays open. |
| End your incident | `CLEAR`, `SAFE` or `CANCEL` | The gateway sends stand-down messages. |
| Answer an open welfare check | `OK` or `HELP` | OK records a safe reply outside an active SOS. HELP raises a real SOS for a participant. |
| See commands | `?` or `? more` | Use the question mark to avoid triggering a welfare response. |
| Check the gateway | `gateway` (or `gw`) | Returns a status summary. |

The gateway contacts configured community responders. A radio receipt does not establish that anyone has read the message or that emergency services have been dispatched.

## From a responder’s radio

An alert from Ann ends with **[#42]**. The first row of `active` might say “1. SOS from Ann”. Use **42** for both commands below.

| Command | Meaning |
|---|---|
| `ACK 42` | I have seen incident #42. |
| `RESPONDING 42` | I am responding to incident #42. |
| `active` | Review senders and responders. The row numbers can change. |

With several incidents open, `ACK` or `RESPONDING` alone returns a menu with IDs. With just one open, the command acts immediately. If an ID has expired, refresh the incident list and verify the sender. Never substitute the current row number.

## On the operator screen

1. Check the dispatcher heartbeat and radio connection. A stale screen cannot confirm current conditions.
2. Match the sender, incident ID and time. Acknowledging the browser alarm silences that screen. A responder sends a separate mesh acknowledgment.
3. After confirming resolution, select **Clear SOS #42** or **STAND DOWN #42** for the matching incident. Verify that it closes. Refresh before retrying a rejected clearance.
4. In Welfare, **HELP RESOLVED** records a cleared request. It does not mean the member sent OK. Closing the check freezes its report and leaves any open SOS active.

## Testing and delivery

- With no active incident, `SOS TEST` checks a non-admin’s link. From an admin radio it starts a labeled drill. A real SOS during the drill opens a new incident with fresh acknowledgments.
- **Waiting** means queued for transmission. **Awaiting ACK** means the gateway is waiting for a radio receipt. **Pending retry** means a failed message is held for later contact.
- The confirmation deadline is 180 seconds. Retryable messages can be attempted up to five more times within 12 hours of the first failure. A lost receipt can cause a duplicate.

[System guide](README.md) · [Operator runbook](OPERATOR_RUNBOOK.md)
