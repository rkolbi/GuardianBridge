# Mesh health and diagnostics

The MAP Radio tab contains Mesh Health, with gateway connection snapshot details
and a filterable node table showing last heard, SNR, hops, battery, voltage,
channel utilization, transmit airtime, device metric age and neighbor reports.
The recently heard filter uses the configured stale-node interval. Missing values
appear as a dash. Older device metrics are marked stale. Select a node for details.

Message Delivery History appears inside MAP → Radio → Mesh Health. It shows
recent outgoing packet records, with search, outcome filters, expandable
event timelines and retry counts. Message Health counts the latest recorded
outcome per packet by last activity over 1 hour, 24 hours or 7 days. Counts cover
all retained records in the period. The history list searches the latest 200
packets, and Show more reveals additional matching records.
The database retains approximately 5,000 packet records, including message text.
Access is restricted to MAP administrators. A long message can appear as several
packets. Retry counts reflect recorded events, which may be truncated for long
histories.

A radio acceptance or relay observation does not prove delivery to a recipient.
A destination acknowledgment indicates transport confirmation, not that a person
read the message. Broadcasts generally lack individual confirmations. Failed
attempts and timeouts may be followed by retries.

Open a node marker and select **Mesh details / trace** to view available telemetry,
neighbor reports and recent trace results. Administrators can request a trace.
Requests are limited to one every 35 seconds gateway-wide. A response may never
arrive. Diagnostics consume airtime and depend on firmware support and channel
configuration.

The map's **Reported links** checkbox displays observed neighbor relationships
when both positions are known. Gray links are over 12 hours old. Links are
observations, not guaranteed routes. Neighbor reports and telemetry appear only
when devices send them. Enable appropriate Meshtastic modules on compatible
devices if needed, taking bandwidth and privacy into account.

Observations are stored locally. Missing values mean no report was received.
The gateway does not automatically change remote device settings.
